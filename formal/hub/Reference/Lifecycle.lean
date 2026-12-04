import Hub.Lifecycle.SchemaInvariant
import Hub.Lifecycle.Versions
import Hub.Lifecycle.SealInvariant
import Hub.Lifecycle.RestoreInvariant
import Reference.Json
import Reference.Run

/-!
# Reference commands: Lifecycle

`schema-admit`, `version-negotiate`, `seal-rotate`, and `restore`: schema
admission and rolling migration, negotiation between component versions, key
rotation, and backup and restore. Replicas, deployments, keys, objects,
credentials, and jobs are named by numbers; protocol families, capabilities,
and message members by strings.

Each replay command runs its steps through the model's `trace`: a refused
step changes nothing and the run goes on. A command that takes `rules` can
replay the same steps under one of the weakened checks the model defines for
its counterexample theorems, so a vector can show the outcome the rule
prevents.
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

/-- A list of numbers as a JSON array. -/
def natsJson (values : List Nat) : Json :=
  listJson (fun n : Nat => toJson n) values

/-- An optional number as JSON. -/
def natOptJson (value : Option Nat) : Json :=
  optJson (fun n : Nat => toJson n) value

/-- A list of numbers; absent means empty. -/
def nats (j : Json) (key : String) : List Nat :=
  fieldOr (List Nat) j key []

/-- A list of strings; absent means empty. -/
def strings (j : Json) (key : String) : List String :=
  fieldOr (List String) j key []

/-- The replay rules named by the input; absent means the specified ones. -/
def rulesOf (j : Json) : String :=
  fieldOr String j "rules" "strict"

/-! ## `schema-admit`

```text
input:  {"binary": BINARY, "database": null | "malformed" | ROW,
         "legacy": {"lineage": N, "newest": N,
                    "identity": {"lineage": N, "generation": N}, "version": N},
         "catalogue": {"needs": [{"generation": N, "needs": N}, ...],
                       "lengths": [{"generation": N, "length": N}, ...]},
         "interval": N,
         "rules": "strict" | "unguardedCommit" | "unsafeReplay",
         "steps": [STEP, ...]}
BINARY: {"lineage": N, "oldest": N, "newest": N}
ROW:    {"lineage": N, "generation": N, "requires": N, "migrating": B, "progress": N}
STEP:   {"op": "boot", "replica": N, "binary": BINARY}
      | {"op": "acquire" | "release" | "create" | "start" | "statement" | "finish"
               | "commit" | "abort" | "evict" | "crash", "replica": N}
      | {"op": "register" | "recheck" | "begin", "replica": N, "now": N}
output: {"admission": {"verdict": S, "plan": [N, ...]},
         "legacy": {"admitted": B},
         "steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "row": ROW | null, "lock": N | null,
         "registry": [{"replica": N, "newest": N}, ...],
         "finished": [N, ...],
         "commits": [{"newest": N, "generation": N, "requires": N, "servable": B}, ...],
         "replicas": [{"replica": N, "phase": S, "newest": N, "checkedAt": N,
                       "work": N | null, "cursor": N, "fresh": B}, ...]}
```

`admission` is present when `binary` is given: the decision that binary takes
on `database` before writing, and the scripts it would run. `legacy` is
present when given: whether the rule that compares an identity embedding the
generation admits that database. The replay starts from an empty database
with no process. `catalogue` gives each script's `needs` and statement count;
a generation not listed has zero for both. `interval` defaults to the
deployed 30 seconds. `finished` and `commits` are newest first; `servable`
says whether the committing binary serves the schema row its commit saw.
`replicas` lists every replica named in `steps`; `fresh` is the result its
periodic check would have now. -/

namespace SchemaAdmit

open Hub.Lifecycle.Schema

/-- Reads a binary's lineage and generation range. -/
def binaryOf (j : Json) : Binary :=
  { lineage := nat j "lineage", oldest := nat j "oldest", newest := nat j "newest" }

/-- Reads a schema row. -/
def rowOf (j : Json) : Row :=
  { lineage := nat j "lineage", generation := nat j "generation", requires := nat j "requires",
    migrating := flag j "migrating", progress := nat j "progress" }

/-- Reads what the binary finds: `null` or absent is an empty database, a string is a malformed one, an object is its schema row. -/
def storedOf (j : Json) : Stored :=
  match j.getObjVal? "database" with
  | .ok (Json.str _) => .malformed
  | .ok (Json.obj fields) => .marked (rowOf (Json.obj fields))
  | _ => .empty

/-- Reads the script catalogue; a generation not listed needs nothing and has no statement. -/
def catalogueOf (j : Json) : Catalogue :=
  let needs := (items j "needs").map fun e => (nat e "generation", nat e "needs")
  let lengths := (items j "lengths").map fun e => (nat e "generation", nat e "length")
  { needs := fun g => (needs.lookup g).getD 0, length := fun g => (lengths.lookup g).getD 0 }

/-- Reads one step. -/
def eventOf (j : Json) : Except String Event := do
  let op ← field String j "op"
  let r := nat j "replica"
  let now := nat j "now"
  match op with
  | "boot" => return .boot r (binaryOf (fieldOr Json j "binary" Json.null))
  | "acquire" => return .acquire r
  | "release" => return .release r
  | "create" => return .create r
  | "start" => return .start r
  | "statement" => return .statement r
  | "finish" => return .finish r
  | "register" => return .register r now
  | "recheck" => return .recheck r now
  | "begin" => return .begin r now
  | "commit" => return .commit r
  | "abort" => return .abort r
  | "evict" => return .evict r
  | "crash" => return .crash r
  | other => throw s!"unknown op {other}"

/-- A schema row as JSON. -/
def rowJson (w : Row) : Json :=
  Json.mkObj
    [("lineage", toJson w.lineage), ("generation", toJson w.generation),
     ("requires", toJson w.requires), ("migrating", toJson w.migrating),
     ("progress", toJson w.progress)]

/-- A committed transaction as JSON, with whether its binary served the row it saw. -/
def commitJson (c : Commit) : Json :=
  Json.mkObj
    [("newest", toJson c.binary.newest), ("generation", toJson c.generation),
     ("requires", toJson c.requires),
     ("servable",
       toJson (decide (Servable c.binary ⟨c.lineage, c.generation, c.requires, false, 0⟩)))]

/-- One replica's volatile state as JSON. -/
def replicaJson (s : State) (r : Nat) : Json :=
  let x := s.replicas r
  Json.mkObj
    [("replica", toJson r), ("phase", reasonName x.phase), ("newest", toJson x.binary.newest),
     ("checkedAt", toJson x.checkedAt), ("work", natOptJson x.work), ("cursor", toJson x.cursor),
     ("fresh", toJson (fresh s r))]

/-- The `schema-admit` command. -/
def run (j : Json) : Except String Json := do
  let cat := catalogueOf (fieldOr Json j "catalogue" Json.null)
  let tm : Timing := { interval := fieldOr Nat j "interval" Timing.standard.interval }
  let steps := items j "steps"
  let events ← steps.mapM eventOf
  let rules := rulesOf j
  let checker : State → Event → Option Refusal :=
    if rules = "unguardedCommit" then unguardedCheck cat tm else check cat tm
  let applier : State → Event → State :=
    if rules = "unsafeReplay" then unsafeApply cat else apply cat
  let (verdicts, final) := trace checker applier State.initial events
  let admission :=
    match j.getObjVal? "binary" with
    | .ok binary =>
      let b := binaryOf binary
      [("admission",
        Json.mkObj
          [("verdict", reasonName (admit b (storedOf j))), ("plan", natsJson (plan b (storedOf j)))])]
    | .error _ => []
  let legacy :=
    match j.getObjVal? "legacy" with
    | .ok l =>
      let identity := fieldOr Json l "identity" Json.null
      let db : LegacyDatabase :=
        { identity := (nat identity "lineage", nat identity "generation"), version := nat l "version" }
      [("legacy",
        Json.mkObj [("admitted", toJson (legacyAdmit (nat l "lineage") (nat l "newest") db))])]
    | .error _ => []
  return Json.mkObj
    (admission ++ legacy ++
      [("steps", listJson verdictJson verdicts),
       ("row", optJson rowJson final.row),
       ("lock", natOptJson final.lock),
       ("registry",
         listJson
           (fun e : Nat × Nat => Json.mkObj [("replica", toJson e.1), ("newest", toJson e.2)])
           final.registry),
       ("finished", natsJson final.finished),
       ("commits", listJson commitJson final.commits),
       ("replicas",
         listJson (replicaJson final) ((steps.map fun step => nat step "replica").eraseDups))])

end SchemaAdmit

/-! ## `version-negotiate`

```text
input:  {"issuer": ADVERT, "peer": ADVERT,
         "operations": [{"name": S, "family": S, "needs": [S, ...]}, ...],
         "schemas": [{"family": S, "version": N, "required": [S, ...],
                      "permitted": [S, ...]}, ...],
         "messages": [{"family": S, "version": N, "members": [S, ...]}, ...],
         "deletes": [{"executor": "legacy" | "conditional", "receipt": B, "key": N,
                      "recorded": N | null, "omitNull": B}, ...],
         "rollout": {"releases": [{"release": N, "accepts": [N, ...]}, ...],
                     "steps": [STEP, ...]}}
ADVERT: {"versions": [{"family": S, "version": N}, ...], "capabilities": [S, ...]}
STEP:   {"op": "join" | "leave", "release": N}
      | {"op": "issue" | "expire", "version": N}
      | {"op": "deliver", "release": N, "version": N}
output: {"operations": [{"name": S, "outcome": "agreed", "version": N}
                        | {"name": S, "outcome": "noCommonVersion"}
                        | {"name": S, "outcome": "missingCapability", "capability": S}, ...],
         "failClosed": [S, ...],
         "messages": [{"reading": "accepted", "version": N}
                      | {"reading": "unknownVersion"}
                      | {"reading": "unknownMember" | "missingMember", "member": S}, ...],
         "deletes": [{"effect": "rejected" | "replayed"}
                     | {"effect": "deleteAny", "key": N}
                     | {"effect": "deleteIfVersion", "key": N, "version": N}, ...],
         "rollout": {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
                     "registered": [N, ...], "inflight": [N, ...],
                     "delivered": [{"release": N, "version": N}, ...],
                     "issuable": [N, ...]}}
```

Every part of the input is optional and each present part produces its part
of the output. `operations` are decided for `issuer` sending to `peer`;
`failClosed` names the operations that are not issued. `messages` are read by
a receiver holding `schemas`. Each of `deletes` is the request an issuer
builds for `key` with the `recorded` version, omitting a null condition when
`omitNull` is set, as handled by `executor`. `rollout` replays steps from a
deployment with no component; a release not listed accepts nothing.
`issuable` lists the versions, among those any listed release accepts, that
could be issued in the final state. -/

namespace VersionNegotiate

open Hub.Lifecycle.Versions

/-- Reads an advertisement. -/
def advertOf (j : Json) : Advert String String :=
  { versions := (items j "versions").map fun e => (fieldOr String e "family" "", nat e "version"),
    capabilities := strings j "capabilities" }

/-- A negotiation outcome as JSON. -/
def outcomeJson (name : String) : Outcome String → Json
  | .agreed version =>
    Json.mkObj [("name", name), ("outcome", "agreed"), ("version", toJson version)]
  | .noCommonVersion => Json.mkObj [("name", name), ("outcome", "noCommonVersion")]
  | .missingCapability capability =>
    Json.mkObj [("name", name), ("outcome", "missingCapability"), ("capability", capability)]

/-- A receiver's reading of a message as JSON. -/
def readingJson : Reading String → Json
  | .accepted version => Json.mkObj [("reading", "accepted"), ("version", toJson version)]
  | .unknownVersion => Json.mkObj [("reading", "unknownVersion")]
  | .unknownMember name => Json.mkObj [("reading", "unknownMember"), ("member", name)]
  | .missingMember name => Json.mkObj [("reading", "missingMember"), ("member", name)]

/-- An executor's handling of a delete request as JSON. -/
def effectJson : Effect → Json
  | .rejected => Json.mkObj [("effect", "rejected")]
  | .replayed => Json.mkObj [("effect", "replayed")]
  | .deleteAny key => Json.mkObj [("effect", "deleteAny"), ("key", toJson key)]
  | .deleteIfVersion key version =>
    Json.mkObj [("effect", "deleteIfVersion"), ("key", toJson key), ("version", toJson version)]

/-- Builds the delete request the input describes and hands it to the executor it names. -/
def deleteOf (j : Json) : Effect :=
  let executor := if fieldOr String j "executor" "conditional" = "legacy" then .legacy else .conditional
  let recorded := fieldOpt Nat j "recorded"
  let request :=
    if flag j "omitNull" then issueDeleteOmitting (nat j "key") recorded
    else issueDelete (nat j "key") recorded
  execute executor (flag j "receipt") request

/-- Reads one rollout step. -/
def eventOf (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "join" => return .join (nat j "release")
  | "leave" => return .leave (nat j "release")
  | "issue" => return .issue (nat j "version")
  | "deliver" => return .deliver (nat j "release") (nat j "version")
  | "expire" => return .expire (nat j "version")
  | other => throw s!"unknown op {other}"

/-- Replays a rollout and prints its final deployment. -/
def rolloutJson (j : Json) : Except String Json := do
  let table := (items j "releases").map fun e => (nat e "release", nats e "accepts")
  let rel : Releases := { accepts := fun n => (table.lookup n).getD [] }
  let events ← (items j "steps").mapM eventOf
  let (verdicts, final) := trace (check rel) apply State.initial events
  let candidates := (table.flatMap (·.2)).eraseDups
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("registered", natsJson final.registered),
     ("inflight", natsJson final.inflight),
     ("delivered",
       listJson
         (fun d : Nat × Nat => Json.mkObj [("release", toJson d.1), ("version", toJson d.2)])
         final.delivered),
     ("issuable", natsJson (candidates.filter fun v => (check rel final (.issue v)).isNone))]

/-- The `version-negotiate` command. -/
def run (j : Json) : Except String Json := do
  let issuer := advertOf (fieldOr Json j "issuer" Json.null)
  let peer := advertOf (fieldOr Json j "peer" Json.null)
  let decided := (items j "operations").map fun e =>
    let name := fieldOr String e "name" ""
    (name, negotiate issuer peer { family := fieldOr String e "family" "", needs := strings e "needs" })
  let table := (items j "schemas").map fun e =>
    ((fieldOr String e "family" "", nat e "version"),
      ({ required := strings e "required", permitted := strings e "permitted" } : Schema String))
  let readings := (items j "messages").map fun e =>
    parse (fun family version => table.lookup (family, version))
      { family := fieldOr String e "family" "", version := nat e "version",
        members := strings e "members" }
  let rollout ←
    match j.getObjVal? "rollout" with
    | .ok r => do
      let out ← rolloutJson r
      pure [("rollout", out)]
    | .error _ => pure []
  return Json.mkObj
    ([("operations", listJson (fun d : String × Outcome String => outcomeJson d.1 d.2) decided),
      ("failClosed",
        listJson (fun d : String × Outcome String => Json.str d.1)
          (decided.filter fun d =>
            match d.2 with
            | .agreed _ => false
            | _ => true)),
      ("messages", listJson readingJson readings),
      ("deletes", listJson (fun e => effectJson (deleteOf e)) (items j "deletes"))] ++ rollout)

end VersionNegotiate

/-! ## `seal-rotate`

```text
input:  {"active": N,
         "rules": "strict" | "dropAnyKey" | "noAcknowledgement",
         "steps": [STEP, ...],
         "firstUse": [FIRST, ...]}
STEP:   {"op": "boot", "replica": N, "keys": [N, ...]}
      | {"op": "learn" | "drop", "replica": N, "key": N}
      | {"op": "join" | "ack" | "crash" | "evict", "replica": N}
      | {"op": "announce", "key": N}
      | {"op": "cancel" | "beginReseal" | "verify"}
      | {"op": "seal", "replica": N, "row": N, "plain": N}
      | {"op": "reseal", "row": N}
FIRST:  {"op": "insert", "replica": N, "candidate": N}
      | {"op": "read" | "crash", "replica": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "rotation": {"phase": "stable", "active": N}
                   | {"phase": "announced" | "resealing", "old": N, "new": N},
         "retired": [N, ...],
         "rows": [{"row": N, "key": N, "plain": N}, ...],
         "members": [N, ...], "acks": [N, ...],
         "replicas": [{"replica": N, "up": B, "joined": B, "serving": B, "keys": [N, ...]}, ...],
         "undecryptable": [{"replica": N, "row": N}, ...],
         "firstUse": {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
                      "slot": N | null,
                      "views": [{"replica": N, "value": N | null}, ...]}}
```

The replay starts from a deployment sealing under key `active` with no
process. Keys are named by fingerprint. `replicas` lists every replica named
in `steps`; `undecryptable` lists each serving replica among them with each
sealed row it cannot open, and is empty under the specified rules. `firstUse`
replays the first-use initialization of a generated secret separately, from
nothing stored; `views` lists the replicas named in its steps. -/

namespace SealRotate

open Hub.Lifecycle.Seal

/-- Reads one step. -/
def eventOf (j : Json) : Except String Event := do
  let op ← field String j "op"
  let r := nat j "replica"
  match op with
  | "boot" => return .boot r (nats j "keys")
  | "learn" => return .learn r (nat j "key")
  | "drop" => return .drop r (nat j "key")
  | "join" => return .join r
  | "ack" => return .ack r
  | "crash" => return .crash r
  | "evict" => return .evict r
  | "announce" => return .announce (nat j "key")
  | "cancel" => return .cancel
  | "beginReseal" => return .beginReseal
  | "seal" => return .seal r (nat j "row") (nat j "plain")
  | "reseal" => return .reseal (nat j "row")
  | "verify" => return .verify
  | other => throw s!"unknown op {other}"

/-- Reads one step of the first-use initialization. -/
def firstOf (j : Json) : Except String FirstUse.Event := do
  let op ← field String j "op"
  let r := nat j "replica"
  match op with
  | "insert" => return .insert r (nat j "candidate")
  | "read" => return .read r
  | "crash" => return .crash r
  | other => throw s!"unknown op {other}"

/-- The rotation record as JSON. -/
def rotationJson : Rotation → Json
  | .stable active => Json.mkObj [("phase", "stable"), ("active", toJson active)]
  | .announced old new =>
    Json.mkObj [("phase", "announced"), ("old", toJson old), ("new", toJson new)]
  | .resealing old new =>
    Json.mkObj [("phase", "resealing"), ("old", toJson old), ("new", toJson new)]

/-- One replica's volatile state as JSON. -/
def replicaJson (s : State) (r : Nat) : Json :=
  let x := s.replicas r
  Json.mkObj
    [("replica", toJson r), ("up", toJson x.up), ("joined", toJson x.joined),
     ("serving", toJson (decide (Serving s r))), ("keys", natsJson x.keys)]

/-- Replays the first-use initialization and prints the stored value and each replica's view. -/
def firstUseJson (steps : List Json) : Except String Json := do
  let events ← steps.mapM firstOf
  let (verdicts, final) := trace FirstUse.check FirstUse.apply FirstUse.State.initial events
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("slot", natOptJson final.slot),
     ("views",
       listJson
         (fun r : Nat => Json.mkObj [("replica", toJson r), ("value", natOptJson (final.views r))])
         ((steps.map fun step => nat step "replica").eraseDups))]

/-- The `seal-rotate` command. -/
def run (j : Json) : Except String Json := do
  let steps := items j "steps"
  let events ← steps.mapM eventOf
  let rules := rulesOf j
  let checker : State → Event → Option Refusal :=
    if rules = "dropAnyKey" then dropAnyCheck
    else if rules = "noAcknowledgement" then unackedCheck
    else check
  let (verdicts, final) := trace checker apply (State.initial (nat j "active")) events
  let named := ((steps.filter fun step => (step.getObjVal? "replica").isOk).map
    fun step => nat step "replica").eraseDups
  let first ← firstUseJson (items j "firstUse")
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("rotation", rotationJson final.rotation),
     ("retired", natsJson final.retired),
     ("rows",
       listJson
         (fun x : Row =>
           Json.mkObj [("row", toJson x.id), ("key", toJson x.key), ("plain", toJson x.plain)])
         final.rows),
     ("members", natsJson final.members),
     ("acks", natsJson final.acks),
     ("replicas", listJson (replicaJson final) named),
     ("undecryptable",
       listJson
         (fun p : Nat × Nat => Json.mkObj [("replica", toJson p.1), ("row", toJson p.2)])
         (undecryptable final named)),
     ("firstUse", first)]

end SealRotate

/-! ## `restore`

```text
input:  {"rules": "strict" | "unfenced", "steps": [STEP, ...]}
STEP:   {"op": "stage" | "publish" | "unpublish" | "collect" | "adopt" | "condemn",
         "deployment": N, "object": N}
      | {"op": "capture" | "reconcile" | "syncRevocations", "deployment": N}
      | {"op": "restore", "snapshot": N}
      | {"op": "issue" | "revoke" | "present", "deployment": N, "credential": N}
      | {"op": "login", "deployment": N, "session": N}
      | {"op": "runJob", "deployment": N, "job": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "current": N, "store": [N, ...], "published": [N, ...],
         "revocations": [N, ...], "receipts": [N, ...],
         "writes": [N, ...], "executions": [N, ...],
         "deployments": [{"incarnation": N, "mode": "normal" | "reconciling",
                          "live": [N, ...], "garbage": [N, ...], "untracked": [N, ...],
                          "missing": [N, ...], "credentials": [N, ...], "applied": N,
                          "sessions": [N, ...], "done": [N, ...]}, ...]}
```

The replay starts from one deployment, incarnation zero, with an empty
database and an empty store. `snapshot` is a position in capture order,
counted from zero. `current` is the incarnation the authority admits;
`published` the keys whose guard records a publication; `writes` the
incarnation of each admitted write and `executions` each job effect, newest
first. `deployments` lists every incarnation that exists. Under `unfenced`
the steps are checked and applied as reported of the current code: no write
is compared with an incarnation, a restore installs the snapshot in ordinary
serving, and credentials are accepted on SQL's word. -/

namespace RestoreReplay

open Hub.Lifecycle.Restore

/-- Reads one step. -/
def eventOf (j : Json) : Except String Event := do
  let op ← field String j "op"
  let d := nat j "deployment"
  match op with
  | "stage" => return .stage d (nat j "object")
  | "publish" => return .publish d (nat j "object")
  | "unpublish" => return .unpublish d (nat j "object")
  | "collect" => return .collect d (nat j "object")
  | "capture" => return .capture d
  | "restore" => return .restore (nat j "snapshot")
  | "reconcile" => return .reconcile d
  | "adopt" => return .adopt d (nat j "object")
  | "condemn" => return .condemn d (nat j "object")
  | "issue" => return .issue d (nat j "credential")
  | "revoke" => return .revoke d (nat j "credential")
  | "syncRevocations" => return .syncRevocations d
  | "present" => return .present d (nat j "credential")
  | "login" => return .login d (nat j "session")
  | "runJob" => return .runJob d (nat j "job")
  | other => throw s!"unknown op {other}"

/-- One incarnation's SQL image as JSON. -/
def dbJson (incarnation : Nat) (db : Db) : Json :=
  Json.mkObj
    [("incarnation", toJson incarnation), ("mode", reasonName db.mode), ("live", natsJson db.live),
     ("garbage", natsJson db.garbage), ("untracked", natsJson db.untracked),
     ("missing", natsJson db.missing), ("credentials", natsJson db.credentials),
     ("applied", toJson db.applied), ("sessions", natsJson db.sessions),
     ("done", natsJson db.done)]

/-- The `restore` command. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM eventOf
  let unfenced := rulesOf j = "unfenced"
  let checker : State → Event → Option Refusal := if unfenced then unfencedCheck else check
  let applier : State → Event → State := if unfenced then unfencedApply else apply
  let (verdicts, final) := trace checker applier State.initial events
  let deployments := (List.range (final.authority.minted + 1)).filterMap fun d =>
    (final.dbs d).map (dbJson d)
  return Json.mkObj
    [("steps", listJson verdictJson verdicts),
     ("current", toJson final.authority.current),
     ("store", natsJson final.store),
     ("published", natsJson final.authority.published),
     ("revocations", natsJson final.authority.revocations),
     ("receipts", natsJson final.authority.receipts),
     ("writes", natsJson final.writes),
     ("executions", natsJson final.executions),
     ("deployments", Json.arr deployments.toArray)]

end RestoreReplay

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("schema-admit", SchemaAdmit.run), ("version-negotiate", VersionNegotiate.run),
   ("seal-rotate", SealRotate.run), ("restore", RestoreReplay.run)]

end Reference.Lifecycle
