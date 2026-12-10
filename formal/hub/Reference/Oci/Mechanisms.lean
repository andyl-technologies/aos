import Hub.Oci.Gc
import Hub.Oci.Upload
import Hub.Oci.Manifest
import Hub.Oci.Inventory
import Hub.Oci.Purge
import Hub.Oci.Quota
import Hub.Oci.Repair
import Hub.Oci.Rules
import Reference.Json
import Reference.Run

/-!
# Reference commands: the mechanisms of the OCI registry

`oci-upload`, `oci-manifest`, `oci-inventory`, `oci-gc`,
`oci-delete-registry`, `oci-quota`, and `oci-repair`. Each command replays a
list of steps from an initial state through the model's own `trace`, and prints for every
step whether the model accepted it (and the reason if not), then the final
state. A refused step changes nothing and the replay continues, so one vector
can show a stale actor being refused and the work carrying on.

Digests, placements, repositories, tag names, runs, replicas, and operations
are numbers. Every clock reading is the reading of the actor taking the
step, given in the step as `now`. The state in each answer is laid out by
the table and column it stands for, so an implementation can be compared
with it row by row.

Five commands take a `rules` field. Absent or `"strict"`, the command
replays the specification. Any other value names one rule of the
specification to drop (`Hub.Oci.Rules` and its counterparts in
`Hub/Oci/Rules.lean`), and the command replays the design the model refutes,
so that a vector can show the bad run next to the vector in which the strict
rules refuse it. A step that exists only in a refuted design is answered
`{"accepted": false, "reason": "notAStep"}` where the protocol being replayed
has no such step.
-/

open Lean

namespace Reference.Oci

/-- The name of a constructor without arguments: its last component. -/
def name {τ : Type} [Repr τ] (value : τ) : String :=
  ((toString (repr value)).splitOn ".").getLastD ""

/-- A step's outcome: accepted, or refused with the model's reason. -/
def outcomeJson {ε : Type} [Repr ε] : Except ε Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (name why))]

/-- A step's outcome under replay rules: accepted, refused with the model's
reason, or not a step of the protocol being replayed. -/
def verdictJson {ρ : Type} [Repr ρ] : Hub.Oci.Verdict ρ → Json
  | .accepted => Json.mkObj [("accepted", Json.bool true)]
  | .refused why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (name why))]
  | .notAStep => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str "notAStep")]

/-- The name of the replay rules an input asks for; absent means the
specification. -/
def rulesOf (j : Json) : String :=
  fieldOr String j "rules" "strict"

/-- A list of numbers as a JSON array. -/
def natsJson (values : List Nat) : Json :=
  listJson (fun (n : Nat) => (n : Json)) values

/-- A list-of-numbers field; absent means empty. -/
def nats (j : Json) (key : String) : List Nat :=
  fieldOr (List Nat) j key []

/-! ## `oci-upload`

```text
input:  {"rules": "strict" | "noRenewal",               (absent: strict)
         "timing": {"claimTtl": N, "heartbeat": N},     (absent: the standard timing)
         "expires": N,
         "steps": [STEP, ...]}
STEP:   {"op": "intend"}
      | {"op": "land",    "chunk": N}
      | {"op": "record",  "chunk": N}
      | {"op": "timeout", "chunk": N}
      | {"op": "append",  "chunk": N, "offset": N, "size": N}
      | {"op": "claim",    "now": N, "work": N}
      | {"op": "renew",    "claim": N, "now": N}
      | {"op": "takeover", "now": N, "work": N}
      | {"op": "materialize"}
      | {"op": "finish",   "claim": N, "now": N, "deduplicated": B}
      | {"op": "cancel"}
      | {"op": "fail",  "now": N}
      | {"op": "clean", "chunk": N}
      | {"op": "crash"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "oci_upload_sessions": {"state": S, "uploaded_size": N, "completion_claim": N,
                                 "expires_at": N, "canonical_written": B},
         "oci_upload_chunks": [{"ordinal": N, "state": S, "object_stored": B}, ...],
         "oci_quota_reservations": {"state": S, "bytes": N}}
```

`rules: "noRenewal"` replays a completion claim that cannot be renewed
(`Hub.Oci.Upload.Rules.noRenewal`): a `renew` step is answered `notAStep`.
-/

namespace Upload

open Hub.Oci.Upload

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "intend" => return .intend
  | "land" => return .land (← field Nat j "chunk")
  | "record" => return .record (← field Nat j "chunk")
  | "timeout" => return .timeout (← field Nat j "chunk")
  | "append" =>
    return .append (← field Nat j "chunk") (← field Nat j "offset") (← field Nat j "size")
  | "claim" => return .claim (← field Nat j "now") (nat j "work")
  | "renew" => return .renew (← field Nat j "claim") (← field Nat j "now")
  | "takeover" => return .takeover (← field Nat j "now") (nat j "work")
  | "materialize" => return .materialize
  | "finish" => return .finish (← field Nat j "claim") (← field Nat j "now") (flag j "deduplicated")
  | "cancel" => return .cancel
  | "fail" => return .fail (← field Nat j "now")
  | "clean" => return .clean (← field Nat j "chunk")
  | "crash" => return .crash
  | other => throw s!"unknown oci-upload step: {other}"

/-- The timing of the input, or the standard one. -/
def parseTiming (j : Json) : Timing :=
  match fieldOr Json j "timing" Json.null with
  | .null => Timing.standard
  | t => { claimTtl := nat t "claimTtl", heartbeat := nat t "heartbeat" }

/-- The staging records as JSON, numbered from the given ordinal. -/
def chunksJson : Nat → List Chunk → List Json
  | _, [] => []
  | ordinal, c :: rest =>
    Json.mkObj
      [("ordinal", ordinal), ("state", name c.stage), ("object_stored", Json.bool c.stored)]
      :: chunksJson (ordinal + 1) rest

/-- The replay rules of the input. -/
def parseRules (j : Json) : Except String Rules :=
  match rulesOf j with
  | "strict" => return Rules.strict
  | "noRenewal" => return Rules.noRenewal
  | other => throw s!"unknown oci-upload rules: {other}"

/-- Replays the steps of one upload session. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let rules ← parseRules j
  let (outcomes, final) :=
    traceWith rules (parseTiming j) (State.initial (nat j "expires")) events
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("oci_upload_sessions", Json.mkObj
       [("state", name final.phase), ("uploaded_size", final.uploaded),
        ("completion_claim", final.claim), ("expires_at", final.expires),
        ("canonical_written", Json.bool final.canonical)]),
     ("oci_upload_chunks", Json.arr (chunksJson 0 final.chunks).toArray),
     ("oci_quota_reservations", Json.mkObj
       [("state", name final.quota), ("bytes", final.reservedBytes)])]

end Upload

/-! ## `oci-manifest`

```text
input:  {"rules": "strict" | "repositoryScopedStamp",   (absent: strict)
         "steps": [STEP, ...]}
STEP:   {"op": "link",           "repository": N, "digest": N}
      | {"op": "setTag",         "repository": N, "tag": N, "digest": N}
      | {"op": "publishTag",     "repository": N, "tag": N, "digest": N}
      | {"op": "deleteTag",      "repository": N, "tag": N}
      | {"op": "deleteManifest", "repository": N, "digest": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "oci_repository_objects": [{"repository": N, "digest": N}, ...],
         "oci_tags": [{"repository": N, "tag": N, "digest": N, "kind": S}, ...],
         "oci_tag_history": [{"repository": N, "tag": N, "before": N | null,
                              "after": N | null}, ...],
         "oci_release_roots": [{"repository": N, "digest": N}, ...],
         "unreferenced": [N, ...]}
```

`oci_tag_history` is oldest first. `unreferenced` lists the digests whose
blob row these steps stamped `unreferenced_since`.
`rules: "repositoryScopedStamp"` replays a manifest delete that stamps
whenever its own repository has no root for the digest
(`Hub.Oci.Manifest.Rules.repositoryScoped`).
-/

namespace Manifest

open Hub.Oci.Manifest

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let repository ← field Nat j "repository"
  match op with
  | "link" => return .link repository (← field Nat j "digest")
  | "setTag" => return .setTag repository (← field Nat j "tag") (← field Nat j "digest")
  | "publishTag" => return .publishTag repository (← field Nat j "tag") (← field Nat j "digest")
  | "deleteTag" => return .deleteTag repository (← field Nat j "tag")
  | "deleteManifest" => return .deleteManifest repository (← field Nat j "digest")
  | other => throw s!"unknown oci-manifest step: {other}"

/-- A repository and digest pair as JSON. -/
def pairJson (pair : Nat × Nat) : Json :=
  Json.mkObj [("repository", pair.1), ("digest", pair.2)]

/-- An optional digest as JSON. -/
def digestJson (digest : Option Nat) : Json :=
  optJson (fun (d : Nat) => (d : Json)) digest

/-- The replay rules of the input. -/
def parseRules (j : Json) : Except String Rules :=
  match rulesOf j with
  | "strict" => return Rules.strict
  | "repositoryScopedStamp" => return Rules.repositoryScoped
  | other => throw s!"unknown oci-manifest rules: {other}"

/-- Replays tag and manifest writers over an empty registry. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let rules ← parseRules j
  let (outcomes, final) := traceWith rules State.initial events
  let tagJson := fun (t : Tag) =>
    Json.mkObj
      [("repository", t.repo), ("tag", t.name), ("digest", t.digest), ("kind", name t.kind)]
  let changeJson := fun (c : Change) =>
    Json.mkObj [("repository", c.repo), ("tag", c.name), ("before", digestJson c.before),
      ("after", digestJson c.after)]
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("oci_repository_objects", listJson pairJson final.links.reverse),
     ("oci_tags", listJson tagJson final.tags.reverse),
     ("oci_tag_history", listJson changeJson final.history.reverse),
     ("oci_release_roots", listJson pairJson final.releaseRoots.reverse),
     ("unreferenced", natsJson final.stamped.reverse)]

end Manifest

/-! ## `oci-inventory`

```text
input:  {"rules": "strict" | "derivedToken",            (absent: strict)
         "objects": [N, ...],
         "unique_token": B,                              (absent: true)
         "steps": [STEP, ...]}
STEP:   {"op": "begin",    "replica": N}
      | {"op": "append",   "replica": N}
      | {"op": "complete", "replica": N}
      | {"op": "mutate",   "digest": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "mutation_epoch": N,
         "objects": [N, ...],
         "claim_token": N | null,
         "oci_provider_inventory_generations":
           {"start_epoch": N, "state": "building" | "complete", "objects": [N, ...]},
         "usable": B,
         "replicas": [{"replica": N, "token": N | null, "cursor": N}, ...]}
```

`rules: "derivedToken"` replays the protocol with a token derived from the
placement, which the model refutes (`Hub.Oci.Inventory.Rules.derivedToken`).
`unique_token: false` is the older spelling of the same and is still
accepted. `objects` at the top level is what the
placement really holds; `usable` says whether the generation is complete at
the current epoch.
-/

namespace Inventory

open Hub.Oci.Inventory

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "begin" => return .begin_ (← field Nat j "replica")
  | "append" => return .append (← field Nat j "replica")
  | "complete" => return .complete (← field Nat j "replica")
  | "mutate" => return .mutate (← field Nat j "digest")
  | other => throw s!"unknown oci-inventory step: {other}"

/-- The replica taking a step, if a replica takes it. -/
def replicaOf : Event → Option Nat
  | .begin_ r | .append r | .complete r => some r
  | .mutate _ => none

/-- The replay rules of the input. The token is derived if either spelling
asks for it. -/
def parseRules (j : Json) : Except String Rules :=
  match rulesOf j with
  | "strict" => return { uniqueToken := fieldOr Bool j "unique_token" true }
  | "derivedToken" => return Rules.derivedToken
  | other => throw s!"unknown oci-inventory rules: {other}"

/-- Replays inventory builders and object writers over one placement. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let rules ← parseRules j
  let (outcomes, final) := traceWith rules (State.initial (nats j "objects")) events
  let token := fun (t : Option Nat) => optJson (fun (n : Nat) => (n : Json)) t
  let replicas := (events.filterMap replicaOf).eraseDups.map fun (r : Nat) =>
    Json.mkObj [("replica", r), ("token", token (final.granted r)), ("cursor", final.cursor r)]
  let generation := final.generation
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("mutation_epoch", final.epoch),
     ("objects", natsJson final.objects),
     ("claim_token", token final.holder),
     ("oci_provider_inventory_generations", Json.mkObj
       [("start_epoch", generation.epoch),
        ("state", if generation.sealed then "complete" else "building"),
        ("objects", natsJson generation.pages)]),
     ("usable", Json.bool (generation.sealed && generation.epoch == final.epoch)),
     ("replicas", Json.arr replicas.toArray)]

end Inventory

/-! ## `oci-gc`

```text
input:  {"rules": "strict" | "unbackedLockCheck" | "standaloneStamp" | "noApplyingExit"
                  | "unplacedRows",                     (absent: strict)
         "steps": [STEP, ...]}
STEP:   {"op": "claim",        "digest": N}
      | {"op": "put",          "digest": N, "placement": N}
      | {"op": "latePut",      "digest": N, "placement": N}
      | {"op": "catalog",      "digest": N, "children": [N], "placements": [N], "size": N, "now": N}
      | {"op": "releaseClaim", "digest": N}
      | {"op": "addRoot",      "kind": KIND, "source": N, "digest": N}
      | {"op": "dropRoot",     "kind": KIND, "source": N, "digest": N, "now": N}
      | {"op": "setGrace",     "seconds": N}
      | {"op": "setRoute",     "enabled": B}
      | {"op": "plan",         "run": N, "captured": N, "candidates": [N],
                               "targets": [{"digest": N, "placement": N, "version": N}],
                               "retire": B, "expires": N}
      | {"op": "planBlocked",  "run": N}
      | {"op": "apply",        "run": N, "now": N}
      | {"op": "abort",        "run": N}
      | {"op": "expire",       "run": N, "now": N}
      | {"op": "dispatch",     "run": N, "action": N}
      | {"op": "providerDelete", "placement": N, "digest": N, "version": N}
      | {"op": "confirm",      "run": N, "action": N}
      | {"op": "giveUp",       "run": N, "action": N}
      | {"op": "finalize",     "run": N}
      | {"op": "repair",       "placement": N, "digest": N, "version": N}
      | {"op": "fenceTake",    "operation": N}
      | {"op": "fenceRelease", "operation": N}
      | {"op": "lateStamp",    "digest": N, "now": N}
KIND:   "tag" | "release" | "history" | "lease" | "upload" | "publication"
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "oci_registry_state": {"mutation_epoch": N, "gc_run_id": N | null,
                                "purge_operation_id": N | null, "grace_seconds": N,
                                "route_enabled": B},
         "oci_blobs": [{"digest": N, "children": [N], "placements": [N], "size": N,
                        "lifecycle_state": S, "unreferenced_since": N | null}, ...],
         "roots": [{"kind": KIND, "source": N, "digest": N}, ...],
         "oci_blob_claims": [{"digest": N, "wrote": [{"placement": N, "version": N}]}, ...],
         "objects": [{"placement": N, "digest": N, "version": N}, ...],
         "oci_gc_runs": [{"id": N, "state": S, "captured_epoch": N, "retire": B, "expires_at": N,
                          "candidates": [N],
                          "oci_gc_placement_actions":
                            [{"digest": N, "placement": N, "version": N, "state": S}, ...],
                          "removed": [N], "restored": [N],
                          "leaked": [{"digest": N, "placement": N}]}, ...],
         "delete_intents": [{"placement": N, "digest": N, "version": N}, ...]}
```

`objects` is what the provider holds, with the upload version of each
object. Rows, claims, objects, and runs are listed for the digests,
placements, and runs the steps mention.

`rules` drops one rule of the specification (`Hub.Oci.Rules`):

* `unbackedLockCheck`: an `addRoot` commits without comparing the lock, the
  fence, or the catalog.
* `standaloneStamp`: `lateStamp` is a step: a planner stamps a row
  unreferenced in a statement of its own. Under any other rules it is
  answered `notAStep`.
* `noApplyingExit`: `giveUp` is answered `notAStep` and `finalize` is refused
  unless every action is confirmed.
* `unplacedRows`: a `catalog` may name no placement.
-/

namespace Gc

open Hub.Oci

/-- A root kind by name. -/
def parseKind : String → Except String RootKind
  | "tag" => return .tag
  | "release" => return .release
  | "history" => return .history
  | "lease" => return .lease
  | "upload" => return .upload
  | "publication" => return .publication
  | other => throw s!"unknown root kind: {other}"

/-- One planned delete: digest, placement, and observed upload version. -/
def parseTarget (j : Json) : Except String (Nat × Nat × Nat) := do
  return (← field Nat j "digest", ← field Nat j "placement", ← field Nat j "version")

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "claim" => return .claim (← field Nat j "digest")
  | "put" => return .put (← field Nat j "digest") (← field Nat j "placement")
  | "latePut" => return .latePut (← field Nat j "digest") (← field Nat j "placement")
  | "catalog" =>
    return .catalog (← field Nat j "digest") (nats j "children") (nats j "placements")
      (nat j "size") (nat j "now")
  | "releaseClaim" => return .releaseClaim (← field Nat j "digest")
  | "addRoot" =>
    return .addRoot (← parseKind (← field String j "kind")) (nat j "source")
      (← field Nat j "digest")
  | "dropRoot" =>
    return .dropRoot (← parseKind (← field String j "kind")) (nat j "source")
      (← field Nat j "digest") (nat j "now")
  | "setGrace" => return .setGrace (← field Nat j "seconds")
  | "setRoute" => return .setRoute (← field Bool j "enabled")
  | "plan" =>
    return .plan (← field Nat j "run") (← field Nat j "captured") (nats j "candidates")
      (← (items j "targets").mapM parseTarget) (flag j "retire") (nat j "expires")
  | "planBlocked" => return .planBlocked (← field Nat j "run")
  | "apply" => return .apply (← field Nat j "run") (nat j "now")
  | "abort" => return .abort (← field Nat j "run")
  | "expire" => return .expire (← field Nat j "run") (nat j "now")
  | "dispatch" => return .dispatch (← field Nat j "run") (← field Nat j "action")
  | "providerDelete" =>
    return .providerDelete (← field Nat j "placement") (← field Nat j "digest")
      (← field Nat j "version")
  | "confirm" => return .confirm (← field Nat j "run") (← field Nat j "action")
  | "giveUp" => return .giveUp (← field Nat j "run") (← field Nat j "action")
  | "finalize" => return .finalize (← field Nat j "run")
  | "repair" =>
    return .repair (← field Nat j "placement") (← field Nat j "digest") (← field Nat j "version")
  | "fenceTake" => return .fenceTake (← field Nat j "operation")
  | "fenceRelease" => return .fenceRelease (← field Nat j "operation")
  | other => throw s!"unknown oci-gc step: {other}"

/-- One step of the input under replay rules: a protocol step, or the
standalone stamp. -/
def parseInput (j : Json) : Except String Input := do
  let op ← field String j "op"
  match op with
  | "lateStamp" => return .lateStamp (← field Nat j "digest") (nat j "now")
  | _ => return .step (← parseStep j)

/-- The protocol step of an input, if it is one. -/
def eventOf : Input → Option Event
  | .step e => some e
  | .lateStamp _ _ => none

/-- The digest a standalone stamp mentions. -/
def stampedOf : Input → List Nat
  | .step _ => []
  | .lateStamp d _ => [d]

/-- The replay rules of the input. -/
def parseRules (j : Json) : Except String Rules :=
  match rulesOf j with
  | "strict" => return Rules.strict
  | "unbackedLockCheck" => return Rules.unbackedLock
  | "standaloneStamp" => return Rules.standaloneStamp
  | "noApplyingExit" => return Rules.noExit
  | "unplacedRows" => return Rules.unplaced
  | other => throw s!"unknown oci-gc rules: {other}"

/-- The digests a step mentions. -/
def digestsOf : Event → List Nat
  | .claim d | .put d _ | .latePut d _ | .releaseClaim d | .addRoot _ _ d | .dropRoot _ _ d _
  | .providerDelete _ d _ | .repair _ d _ => [d]
  | .catalog d children _ _ _ => d :: children
  | .plan _ _ candidates targets _ _ => candidates ++ targets.map (·.1)
  | _ => []

/-- The placements a step mentions. -/
def placementsOf : Event → List Nat
  | .put _ p | .latePut _ p | .providerDelete p _ _ | .repair p _ _ => [p]
  | .catalog _ _ placed _ _ => placed
  | .plan _ _ _ targets _ _ => targets.map (·.2.1)
  | _ => []

/-- The run a step mentions. -/
def runOf : Event → Option Nat
  | .plan r _ _ _ _ _ | .planBlocked r | .apply r _ | .abort r | .expire r _ | .dispatch r _
  | .confirm r _ | .giveUp r _ | .finalize r => some r
  | _ => none

/-- An optional number as JSON. -/
def optNat (value : Option Nat) : Json :=
  optJson (fun (n : Nat) => (n : Json)) value

/-- A blob row as JSON. -/
def blobJson (d : Nat) (row : Blob) : Json :=
  Json.mkObj
    [("digest", d), ("children", natsJson row.children), ("placements", natsJson row.placed),
     ("size", row.size), ("lifecycle_state", name row.lifecycle),
     ("unreferenced_since", optNat row.since)]

/-- An action as JSON. -/
def actionJson (a : Action) : Json :=
  Json.mkObj
    [("digest", a.digest), ("placement", a.placement), ("version", a.version),
     ("state", name a.phase)]

/-- A run as JSON. -/
def runJson (id : Nat) (run : Run) : Json :=
  Json.mkObj
    [("id", id), ("state", name run.phase), ("captured_epoch", run.captured),
     ("retire", Json.bool run.retire), ("expires_at", run.expires),
     ("candidates", natsJson run.candidates),
     ("oci_gc_placement_actions", listJson actionJson run.actions),
     ("removed", natsJson run.removed), ("restored", natsJson run.restored),
     ("leaked", listJson
       (fun (leak : Nat × Nat) => Json.mkObj [("digest", leak.1), ("placement", leak.2)])
       run.leaked)]

/-- Replays every party's steps over an empty registry. -/
def run (j : Json) : Except String Json := do
  let inputs ← (items j "steps").mapM parseInput
  let rules ← parseRules j
  let (outcomes, final) := traceWith rules State.initial inputs
  let events := inputs.filterMap eventOf
  let digests := (events.flatMap digestsOf ++ inputs.flatMap stampedOf).eraseDups
  let placements := (events.flatMap placementsOf).eraseDups
  let runs := (events.filterMap runOf).eraseDups
  let blobs := digests.filterMap fun d => (final.blobs d).map (blobJson d)
  let claims := digests.filterMap fun d =>
    (final.claims d).map fun wrote =>
      Json.mkObj [("digest", d), ("wrote", listJson
        (fun (w : Nat × Nat) => Json.mkObj [("placement", w.1), ("version", w.2)]) wrote)]
  let objects := placements.flatMap fun p =>
    digests.filterMap fun d =>
      (final.store p d).map fun v => Json.mkObj [("placement", p), ("digest", d), ("version", v)]
  let rootJson := fun (root : Root) =>
    Json.mkObj [("kind", name root.kind), ("source", root.source), ("digest", root.digest)]
  let intentJson := fun (i : Intent) =>
    Json.mkObj [("placement", i.placement), ("digest", i.digest), ("version", i.version)]
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("oci_registry_state", Json.mkObj
       [("mutation_epoch", final.epoch), ("gc_run_id", optNat final.lock),
        ("purge_operation_id", optNat final.fence), ("grace_seconds", final.grace),
        ("route_enabled", Json.bool final.routeEnabled)]),
     ("oci_blobs", Json.arr blobs.toArray),
     ("roots", listJson rootJson final.roots),
     ("oci_blob_claims", Json.arr claims.toArray),
     ("objects", Json.arr objects.toArray),
     ("oci_gc_runs", Json.arr (runs.filterMap fun r => (final.runs r).map (runJson r)).toArray),
     ("delete_intents", listJson intentJson final.intents)]

end Gc

/-! ## `oci-delete-registry`

```text
input:  {"rules": "strict" | "unsettledInventory",      (absent: strict)
         "placements": [N, ...],
         "objects": [{"placement": N, "digest": N}, ...],
         "steps": [STEP, ...]}
STEP:   {"op": "write",  "placement": N, "digest": N}
      | {"op": "land"}
      | {"op": "settle"}
      | {"op": "remove", "placement": N, "digest": N}
      | {"op": "retire"}
      | {"op": "fence"}
      | {"op": "inventory", "placement": N}
      | {"op": "commit"}
      | {"op": "fail"}
      | {"op": "cancel"}
      | {"op": "retry"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "oci_registry_delete_operations": {"state": S},
         "oci_registry_state": {"mutation_epoch": N, "purge_fence": B},
         "retired": B,
         "objects": [{"placement": N, "digest": N}, ...],
         "write_intents": [{"placement": N, "digest": N}, ...],
         "listed_empty": [N, ...]}
```

`objects` is what the provider holds. `write_intents` are the requests sent
and not yet settled, oldest first. `rules: "unsettledInventory"` replays a
deletion whose listings and commit do not wait for write requests
(`Hub.Oci.Purge.Rules.unsettled`).
-/

namespace Purge

open Hub.Oci.Purge

/-- A placement and digest pair of the input. -/
def parsePair (j : Json) : Except String (Nat × Nat) := do
  return (← field Nat j "placement", ← field Nat j "digest")

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "write" => return .write (← field Nat j "placement") (← field Nat j "digest")
  | "land" => return .land
  | "settle" => return .settle
  | "remove" => return .remove (← field Nat j "placement") (← field Nat j "digest")
  | "retire" => return .retire
  | "fence" => return .fence
  | "inventory" => return .inventory (← field Nat j "placement")
  | "commit" => return .commit
  | "fail" => return .fail
  | "cancel" => return .cancel
  | "retry" => return .retry
  | other => throw s!"unknown oci-delete-registry step: {other}"

/-- A placement and digest pair as JSON. -/
def pairJson (pair : Nat × Nat) : Json :=
  Json.mkObj [("placement", pair.1), ("digest", pair.2)]

/-- The replay rules of the input. -/
def parseRules (j : Json) : Except String Rules :=
  match rulesOf j with
  | "strict" => return Rules.strict
  | "unsettledInventory" => return Rules.unsettled
  | other => throw s!"unknown oci-delete-registry rules: {other}"

/-- Replays writers, the provider, and the deletion operation. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let objects ← (items j "objects").mapM parsePair
  let rules ← parseRules j
  let (outcomes, final) :=
    traceWith rules (State.initial (nats j "placements") objects) events
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("oci_registry_delete_operations", Json.mkObj [("state", name final.phase)]),
     ("oci_registry_state", Json.mkObj
       [("mutation_epoch", final.epoch), ("purge_fence", Json.bool final.fence)]),
     ("retired", Json.bool final.retired),
     ("objects", listJson pairJson final.objects),
     ("write_intents", listJson pairJson final.inflight),
     ("listed_empty", natsJson final.listedEmpty.reverse)]

end Purge

/-! ## `oci-quota`

```text
input:  {"limit": N,
         "steps": [STEP, ...]}
STEP:   {"op": "open",     "digest": N}
      | {"op": "reserve",  "reservation": N, "bytes": N}
      | {"op": "commit",   "reservation": N}
      | {"op": "release",  "reservation": N}
      | {"op": "uncharge", "reservation": N}
      | {"op": "crash"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "org_usage": {"max_bytes": N, "used_bytes": N},
         "oci_quota_reservations": [{"id": N, "digest": N, "bytes": N, "state": S}, ...]}
```

A reservation is named by its position, in the order the `open` steps were
accepted, from zero.
-/

namespace Quota

open Hub.Oci.Quota

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "open" => return .open_ (← field Nat j "digest")
  | "reserve" => return .reserve (← field Nat j "reservation") (← field Nat j "bytes")
  | "commit" => return .commit (← field Nat j "reservation")
  | "release" => return .release (← field Nat j "reservation")
  | "uncharge" => return .uncharge (← field Nat j "reservation")
  | "crash" => return .crash
  | other => throw s!"unknown oci-quota step: {other}"

/-- The reservations as JSON, numbered from the given position. -/
def rowsJson : Nat → List Reservation → List Json
  | _, [] => []
  | id, r :: rest =>
    Json.mkObj [("id", id), ("digest", r.digest), ("bytes", r.bytes), ("state", name r.phase)]
      :: rowsJson (id + 1) rest

/-- Replays uploads, catalog writers, and collection over one ledger. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace (State.initial (nat j "limit")) events
  return Json.mkObj
    [("steps", listJson outcomeJson outcomes),
     ("org_usage", Json.mkObj [("max_bytes", final.limit), ("used_bytes", final.used)]),
     ("oci_quota_reservations", Json.arr (rowsJson 0 final.rows).toArray)]

end Quota

/-! ## `oci-repair`

```text
input:  {"epoch": N,
         "expires": N,
         "targets": [{"digest": N, "placement": N, "version": N}, ...],
         "steps": [STEP, ...]}
STEP:   {"op": "mutate"}
      | {"op": "setBusy", "busy": B}
      | {"op": "apply",   "now": N}
      | {"op": "abort"}
      | {"op": "expire",  "now": N}
      | {"op": "send",    "action": N}
      | {"op": "confirm", "action": N}
      | {"op": "giveUp",  "action": N}
      | {"op": "finish"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "oci_untracked_repair_plans": {"state": S, "captured_epoch": N, "expires_at": N},
         "oci_registry_state": {"mutation_epoch": N, "locked_or_fenced": B},
         "actions": [{"digest": N, "placement": N, "version": N, "state": S}, ...]}
```

The plan is built at `epoch` with one waiting action per target. `mutate`
is any catalog-affecting writer of the registry; `setBusy` is a
garbage-collection run or a deletion taking or releasing it.
-/

namespace Repair

open Hub.Oci.Repair

/-- One target of the plan as a waiting action. -/
def parseTarget (j : Json) : Except String Hub.Oci.Action := do
  return ⟨← field Nat j "digest", ← field Nat j "placement", ← field Nat j "version", .waiting⟩

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "mutate" => return .mutate
  | "setBusy" => return .setBusy (← field Bool j "busy")
  | "apply" => return .apply (← field Nat j "now")
  | "abort" => return .abort
  | "expire" => return .expire (← field Nat j "now")
  | "send" => return .send (← field Nat j "action")
  | "confirm" => return .confirm (← field Nat j "action")
  | "giveUp" => return .giveUp (← field Nat j "action")
  | "finish" => return .finish
  | other => throw s!"unknown oci-repair step: {other}"

/-- Replays one repair plan and the writers it races. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let targets ← (items j "targets").mapM parseTarget
  let (outcomes, final) := trace (State.initial (nat j "epoch") (nat j "expires") targets) events
  return Json.mkObj
    [("steps", listJson outcomeJson outcomes),
     ("oci_untracked_repair_plans", Json.mkObj
       [("state", name final.phase), ("captured_epoch", final.captured),
        ("expires_at", final.expires)]),
     ("oci_registry_state", Json.mkObj
       [("mutation_epoch", final.epoch), ("locked_or_fenced", Json.bool final.busy)]),
     ("actions", listJson Gc.actionJson final.actions)]

end Repair

/-- The commands of the mechanisms, each replayed on its own. -/
def mechanismCommands : List Reference.Command :=
  [("oci-upload", Upload.run), ("oci-manifest", Manifest.run), ("oci-inventory", Inventory.run),
   ("oci-gc", Gc.run), ("oci-delete-registry", Purge.run), ("oci-quota", Quota.run),
   ("oci-repair", Repair.run)]

end Reference.Oci
