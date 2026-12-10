import Hub.Publish.RestoreCounterexample
import Hub.Publish.RolloutInvariant
import Reference.Json
import Reference.Run

/-!
# Reference commands: publication across a restore and a rollout

`publication-restore` replays publication steps interleaved with a backup, a
restore, and reconciliation through `Hub.Publish.Restore.trace`.
`publication-rollout` replays publication steps taken by replicas of
different releases, with releases joining and leaving, through
`Hub.Publish.Rollout.trace`. Each prints, for every step, whether the model
accepted it and the reason if not, then a projection of the final state. A
refused step changes nothing and the replay continues.

Placements, publications, releases, format versions, members, tokens, and
incarnations are natural numbers. A crash is not a step.
-/

open Lean

namespace Reference.Publish.Restore

open Hub.Publish.Publication (Phase Op Timing)

/-- The last component of a constructor's printed name. -/
def shortName (full : String) : String :=
  (full.splitOn ".").getLast?.getD full

/-- An optional number as JSON. -/
def optNat : Option Nat → Json := optJson fun (n : Nat) => (n : Json)

/-- A list of numbers as JSON. -/
def natsJson (values : List Nat) : Json := listJson (fun (n : Nat) => (n : Json)) values

/-- A step's outcome, given the name of the reason for a refusal. -/
def verdictJson {ε : Type} (name : ε → String) : Except ε Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (name why))]

/-- One step of the publication protocol, in the encoding of the
`publication` command. -/
def parsePublicationStep (op : String) (j : Json) :
    Except String Hub.Publish.Publication.Event := do
  let id := nat j "id"
  let token := nat j "token"
  let p := nat j "placement"
  match op with
  | "create" =>
    return .create id (fieldOpt Nat j "parent") (fieldOr (List Nat) j "required" []) (nat j "now")
  | "declare" => return .declare id (nat j "object")
  | "present" => return .present id p (nat j "object")
  | "openPointers" => return .openPointers id (nat j "now")
  | "renew" => return .renew id token (nat j "now")
  | "beginAdvance" => return .beginAdvance id token p
  | "dispatch" => return .dispatch id token p
  | "land" => return .land p
  | "lose" => return .lose p
  | "settle" => return .settle p
  | "finalize" => return .finalize id token p
  | "commit" => return .commit id token
  | "abort" => return .abort id token
  | "expire" => return .expire id (nat j "now")
  | "restoreDispatch" => return .restoreDispatch id p
  | "restoreFinish" => return .restoreFinish id p
  | "release" => return .release id
  | "retire" => return .retire id
  | other => throw s!"unknown publication step: {other}"

/-- The name of a publication state. -/
def phaseName : Phase → String
  | .preparing => "preparing"
  | .writingPointers => "writing_pointers"
  | .ready => "ready"
  | .failed => "failed"
  | .retired => "retired"

/-- A pointer write in transit as JSON. -/
def opJson (o : Op) : Json :=
  Json.mkObj
    [("value", optNat o.value),
     ("status", match o.status with | .flying => "flying" | .landed => "landed" | .lost => "lost")]

/-- The deadlines of the input, defaulting to the standard ones. -/
def parseTiming (j : Json) : Timing :=
  let t := fieldOr Json j "timing" Json.null
  { prepareTtl := fieldOr Nat t "prepareTtl" Timing.standard.prepareTtl
    pointerTtl := fieldOr Nat t "pointerTtl" Timing.standard.pointerTtl }

/-! ## `publication-restore`

```text
input:  {"placements": [N, ...], "timing": {"prepareTtl": N, "pointerTtl": N},
         "steps": [STEP, ...]}
STEP:   {"op": "capture" | "restore" | "reconcile"}
      | a step of the `publication` command, with "incarnation": N
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "deployment": {"mode": "normal" | "reconciling", "incarnation": N,
                        "incarnations_minted": N, "next_generation": N},
         "registry_publication_state": {
           "current_publication_id": N | null, "pointer_publication_id": N | null,
           "pointer_epoch": N},
         "registry_publications": [
           {"publication_id": N, "state": S, "parent_publication_id": N | null,
            "created_incarnation": N}, ...],
         "registry_placement_publication_watermarks": [
           {"placement_id": N, "mutable_publication_id": N | null,
            "pending_publication_id": N | null, "restore_publication_id": N | null,
            "store_pointer": N | null,
            "effect": {"value": N | null, "status": "flying" | "landed" | "lost",
                       "incarnation": N} | null,
            "servable": B}, ...],
         "backup": null | {"current_publication_id": N | null, "next_generation": N}}
```

The replay starts from a registry with no publication, incarnation zero, in
normal mode, with no backup. `incarnation` on a publication step is the
incarnation its caller believes current (absent means zero); `land` and
`lose` ignore it. `capture` saves the publication rows, `restore` puts them
back and mints the next incarnation, `reconcile` is the inventory pass.
`store_pointer` and `effect` are store state and are not restored.
`registry_publications` lists every publication a step named that has a row
at the end. Reasons are the constructors of `Hub.Publish.Restore.Refusal`;
where the publication protocol refuses, the reason is the constructor of
`Hub.Publish.Publication.Refusal`. -/

namespace Restore

open Hub.Publish.Restore

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "capture" => return .capture
  | "restore" => return .restore
  | "reconcile" => return .reconcile
  | other => return .pub (nat j "incarnation") (← parsePublicationStep other j)

/-- The name of a refusal. -/
def reasonName : Refusal → String
  | .publication why => shortName (reprStr why)
  | other => shortName (reprStr other)

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .pub _ e => Hub.Publish.Rollout.subject e
  | _ => none

/-- Replays publication, backup, restore, and reconciliation steps. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace (parseTiming j) (State.initial placements) events
  let ids := (events.filterMap idOf).eraseDups
  let publications := ids.filterMap fun id =>
    (final.db.phase id).map fun phase =>
      Json.mkObj
        [("publication_id", id),
         ("state", phaseName phase),
         ("parent_publication_id", optNat (final.db.pubs id).parent),
         ("created_incarnation", final.born id)]
  return Json.mkObj
    [("steps", listJson (verdictJson reasonName) outcomes),
     ("deployment", Json.mkObj
       [("mode", match final.mode with | .normal => "normal" | .reconciling => "reconciling"),
        ("incarnation", final.authority.current),
        ("incarnations_minted", final.authority.minted),
        ("next_generation", final.minted)]),
     ("registry_publication_state", Json.mkObj
       [("current_publication_id", optNat final.db.head),
        ("pointer_publication_id", optNat final.db.slot),
        ("pointer_epoch", final.db.epoch)]),
     ("registry_publications", Json.arr publications.toArray),
     ("registry_placement_publication_watermarks", listJson (fun (p : Nat) => Json.mkObj
       [("placement_id", p),
        ("mutable_publication_id", optNat (final.db.wm p).mutable),
        ("pending_publication_id", optNat (final.db.wm p).pending),
        ("restore_publication_id", optNat (final.db.wm p).restore),
        ("store_pointer", optNat (final.db.pointer p)),
        ("effect", optJson (fun (o : Op) =>
          (opJson o).setObjVal! "incarnation" (final.opInc p)) (final.db.op p)),
        ("servable", Json.bool (decide (servable final p)))]) placements),
     ("backup", optJson (fun (c : Capture) => Json.mkObj
       [("current_publication_id", optNat c.rows.head),
        ("next_generation", c.minted)]) final.capture)]

end Restore

/-! ## `publication-rollout`

```text
input:  {"placements": [N, ...], "timing": {"prepareTtl": N, "pointerTtl": N},
         "formats": {"known": [N, ...],
                     "written": [{"version": N, "members": [N, ...]}, ...],
                     "schemas": [{"release": N, "version": N, "required": [N, ...],
                                  "permitted": [N, ...]}, ...]},
         "steps": [STEP, ...]}
STEP:   {"op": "join" | "leave", "release": N}
      | {"op": "retireFormat", "version": N}
      | {"op": "create", "release": N, "id": N, "parent": N | null, "required": [N, ...],
         "now": N, "version": N}
      | any other step of the `publication` command, with "release": N
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "accepts": [{"release": N, "versions": [N, ...]}, ...],
         "registered_releases": [N, ...],
         "formats_in_use": [N, ...],
         "current_publication_id": N | null,
         "registry_publications": [
           {"publication_id": N, "state": S, "format_version": N,
            "required_placements": [N, ...]}, ...],
         "store_pointers": [{"placement_id": N, "store_pointer": N | null}, ...]}
```

The replay starts from a registry with no publication and no replica.
`formats` gives each release's closed schemas and the members a writer of
each version writes; a release accepts a version when
`Hub.Lifecycle.Versions.parse` reads a row written under it, and `accepts`
prints the result for every release a step or a schema names. `release` on a
step is the release of the replica taking it (absent means zero); `land` and
`lose` need no replica. Reasons are the constructors of
`Hub.Publish.Rollout.Refusal`; where the rollout rules or the publication
protocol refuse, the reason is the constructor of
`Hub.Lifecycle.Versions.Refusal` or `Hub.Publish.Publication.Refusal`. -/

namespace Rollout

open Hub.Publish.Rollout
open Hub.Lifecycle.Versions (Schema)

/-- The formats of the input. -/
def parseFormats (j : Json) : Formats :=
  let f := fieldOr Json j "formats" Json.null
  let written := items f "written"
  let schemas := items f "schemas"
  { known := fieldOr (List Nat) f "known" []
    written := fun version =>
      match written.find? (fun w => nat w "version" == version) with
      | some w => fieldOr (List Nat) w "members" []
      | none => []
    schemas := fun release version =>
      (schemas.find? (fun x => nat x "release" == release && nat x "version" == version)).map
        fun x =>
          { required := fieldOr (List Nat) x "required" []
            permitted := fieldOr (List Nat) x "permitted" [] } }

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let release := nat j "release"
  match op with
  | "join" => return .join release
  | "leave" => return .leave release
  | "retireFormat" => return .retireFormat (nat j "version")
  | "create" =>
    return .create release (nat j "id") (fieldOpt Nat j "parent")
      (fieldOr (List Nat) j "required" []) (nat j "now") (nat j "version")
  | other => return .act release (← parsePublicationStep other j)

/-- The name of a refusal. -/
def reasonName : Refusal → String
  | .rollout why => shortName (reprStr why)
  | .publication why => shortName (reprStr why)
  | other => shortName (reprStr other)

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .create _ id _ _ _ _ => some id
  | .act _ e => subject e
  | _ => none

/-- The release a step names, if it names one. -/
def releaseOf : Event → Option Nat
  | .join n | .leave n | .create n _ _ _ _ _ | .act n _ => some n
  | .retireFormat _ => none

/-- Replays publication steps by replicas of different releases. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let formats := parseFormats j
  let rel := formats.releases
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace rel (parseTiming j) (State.initial placements) events
  let ids := (events.filterMap idOf).eraseDups
  let schemaReleases :=
    (items (fieldOr Json j "formats" Json.null) "schemas").map fun x => nat x "release"
  let releases := (schemaReleases ++ events.filterMap releaseOf).eraseDups
  let publications := ids.filterMap fun id =>
    (final.pubs.phase id).map fun phase =>
      Json.mkObj
        [("publication_id", id),
         ("state", Restore.phaseName phase),
         ("format_version", final.format id),
         ("required_placements", natsJson (final.pubs.pubs id).required)]
  return Json.mkObj
    [("steps", listJson (verdictJson reasonName) outcomes),
     ("accepts", listJson (fun (n : Nat) => Json.mkObj
       [("release", n), ("versions", natsJson (rel.accepts n))]) releases),
     ("registered_releases", natsJson final.roll.registered),
     ("formats_in_use", natsJson final.roll.inflight),
     ("current_publication_id", optNat final.pubs.head),
     ("registry_publications", Json.arr publications.toArray),
     ("store_pointers", listJson (fun (p : Nat) => Json.mkObj
       [("placement_id", p), ("store_pointer", optNat (final.pubs.pointer p))]) placements)]

end Rollout

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("publication-restore", Restore.run), ("publication-rollout", Rollout.run)]

end Reference.Publish.Restore
