import Hub.Publish.RegistryRestoreCounterexample
import Hub.Publish.RegistryRolloutInvariant
import Reference.Publish.Registry

/-!
# Reference commands: a registry across a restore and a rolling deploy

`registry-restore` replays transactions of a whole registry and its mirror
import together with backups, restores, and reconciliation
(`Hub.Publish.RegistryRestore`). `registry-rollout` replays the same
transactions taken by replicas of different releases, with a format version
on every row (`Hub.Publish.RegistryRollout`). Both use the step syntax of the
`registry` and `mirror-import` commands.
-/

open Lean

namespace Reference.Publish.RegistryRestore

open Hub.Publish

/-- A step of the registry or, with `"row": "mirror"`, of the import. -/
def parseBase (j : Json) : Except String RegistryRollout.Base := do
  match fieldOpt String j "row" with
  | some "mirror" => return .mirror (← Mirror.parseStep j)
  | _ => return .reg (← Registry.parseStep j)

/-- The registry rows both commands print. -/
def registryJson (placements : List Nat) (ids : List Nat) (reg : Hub.Publish.Registry.State) :
    List (String × Json) :=
  [("registry_publication_state", Json.mkObj
     [("current_publication_id", optNat reg.pub.head),
      ("pointer_publication_id", optNat reg.pub.slot)]),
   ("registry_publications", Json.arr (ids.filterMap fun id =>
     (reg.pub.phase id).map fun phase => Json.mkObj
       [("publication_id", id),
        ("state", Publication.phaseName phase),
        ("holds_ticket", Json.bool (decide (id ∈ reg.live))),
        ("manifest_session", Json.bool (reg.manifest id).session.isSome),
        ("release_chain", Registry.fateName (reg.release.publication id))]).toArray),
   ("registry_placement_publication_watermarks", listJson (fun (p : Nat) => Json.mkObj
     [("placement_id", p),
      ("mutable_publication_id", optNat (reg.pub.wm p).mutable),
      ("store_pointer", optNat (reg.pub.pointer p)),
      ("store_floor", reg.auth.floor p)]) placements),
   ("registry_index", Json.mkObj
     [("generation", reg.index.generation),
      ("state", Index.statusName reg.index.status),
      ("busy", Json.bool reg.index.busy)]),
   ("channels", Json.mkObj
     [("frontier", optNat reg.channel.frontier),
      ("floor", reg.channel.floor),
      ("resource_version", reg.channel.version)]),
   ("staged_releases", Json.mkObj
     [("state", optJson (fun phase => Json.str (Staged.phaseName phase)) reg.stage.phase),
      ("publication_id", optNat reg.stagePub),
      ("publication_state", Staged.progressName reg.stage.publication)])]

/-! ## `registry-restore`

```text
input:  {"placements": [N, ...], "writer": WRITER, "steps": [STEP, ...]}
STEP:   {"op": "capture" | "restore" | "reconcile"}
      | a step of the `registry` command, with "incarnation": N
      | {"row": "mirror", ...a step of `mirror-import`, "incarnation": N}
output: {"steps": [{"accepted": true}
                   | {"accepted": false, "row": S, "reason": S}, ...],
         "deployment": {"mode": "normal" | "reconciling", "incarnation": N,
                        "next_generation": N, "backup": B},
         "receipts": {"observed_placement": N | null, "observed_generation": N,
                      "index_generation": N, "channel_floor": N,
                      "ledger_generation": N, "timestamp_version": N},
         "surface_write_authorities": {
           "reconciliation_state": S, "desired_generation": N,
           "observed_generation": N, "observed_placement": N | null,
           "writes_in_flight": N, "effective_writer": N | null,
           "landed": [{"placement_id": N, "generation": N}, ...]},
         "registry_publication_state": {...}, "registry_publications": [...],
         "registry_placement_publication_watermarks": [
           {"placement_id": N, "mutable_publication_id": N | null,
            "store_pointer": N | null, "store_floor": N, "servable": B}, ...],
         "registry_index": {...}, "channels": {...}, "staged_releases": {...},
         "release_chain": {"ledger_generation": N, "timestamp_version": N},
         "mirror_import_objects": {"state": S} | null,
         "mirror_store": {"stage_object": B, "final_object": B, "catalogued": B,
                          "unknown_outcome": B}}
```

The replay starts from `Hub.Publish.RegistryRestore.State.initial placements
writer` with the standard timings. `incarnation` is the incarnation the
caller believes current (absent means zero); what a store or the environment
does ignores it. `capture` saves every row, `restore` puts them back and
mints the next incarnation, `reconcile` is the pass. `receipts` is what was
shown to the world, which no restore changes. `store_pointer`, `store_floor`,
`landed`, and `mirror_store` are store state. The ledger generation and the
timestamp version are the stored numbers: position plus offset. A refusal by
the restore fence has row `"restore"` and a constructor of
`Hub.Publish.RegistryRestore.Refusal`; any other refusal is printed as the
`registry` and `mirror-import` commands print it. -/

namespace Restore

open Hub.Publish.RegistryRestore

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let layer :=
    match fieldOpt String j "row", fieldOpt String j "op" with
    | none, some "capture" => some Event.capture
    | none, some "restore" => some Event.restore
    | none, some "reconcile" => some Event.reconcile
    | _, _ => none
  match layer with
  | some e => return e
  | none =>
    match ← parseBase j with
    | .reg e => return .reg (nat j "incarnation") e
    | .mirror e => return .mirror (nat j "incarnation") e

/-- A step's outcome. -/
def verdict : Except Refusal Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error (.registry why) => Registry.verdict (.error why)
  | .error (.mirror why) => Registry.refusalJson "mirror" (reprStr why)
  | .error why => Registry.refusalJson "restore" (reprStr why)

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .reg _ e => Registry.idOf e
  | _ => none

/-- Replays registry transactions, backups, restores, and reconciliation. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let writer := Authority.parseWriter (fieldOr Json j "writer" Json.null)
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace .standard (State.initial placements writer) events
  let ids := (events.filterMap idOf).eraseDups
  let reg := final.reg
  let placementOf := fun (w : Hub.Publish.Authority.Writer) => w.placement
  let watermarks := listJson (fun (p : Nat) => Json.mkObj
    [("placement_id", p),
     ("mutable_publication_id", optNat (reg.pub.wm p).mutable),
     ("store_pointer", optNat (reg.pub.pointer p)),
     ("store_floor", reg.auth.floor p),
     ("servable", Json.bool (decide (servable final p)))]) placements
  let rows := (registryJson placements ids reg).map fun (name, value) =>
    if name == "registry_placement_publication_watermarks" then (name, watermarks)
    else (name, value)
  return Json.mkObj <|
    [("steps", listJson verdict outcomes),
     ("deployment", Json.mkObj
       [("mode", match final.mode with | .normal => "normal" | .reconciling => "reconciling"),
        ("incarnation", final.authority.current),
        ("next_generation", final.minted),
        ("backup", Json.bool final.capture.isSome)]),
     ("receipts", Json.mkObj
       [("observed_placement", optNat (final.seen.observed.map placementOf)),
        ("observed_generation", final.seen.observedGen),
        ("index_generation", final.seen.indexGen),
        ("channel_floor", final.seen.floor),
        ("ledger_generation", final.seen.ledgerGen),
        ("timestamp_version", final.seen.tsVersion)]),
     ("surface_write_authorities", Json.mkObj
       [("reconciliation_state", Authority.reconName reg.auth.recon),
        ("desired_generation", reg.auth.desiredGen),
        ("observed_generation", reg.auth.observedGen),
        ("observed_placement", optNat (reg.auth.observed.map placementOf)),
        ("writes_in_flight", reg.auth.inflight),
        ("effective_writer", optNat (Hub.Publish.Authority.effective reg.auth)),
        ("landed", listJson (fun (t : Hub.Publish.Authority.Ticket) => Json.mkObj
          [("placement_id", t.placement), ("generation", t.generation)]) reg.auth.landed)])] ++
    rows ++
    [("release_chain", Json.mkObj
       [("ledger_generation", final.ledgerSkip + reg.release.ledger.length),
        ("timestamp_version", final.tsSkip + reg.release.timestamps.length)]),
     ("mirror_import_objects",
       optJson (fun (phase : Hub.Publish.Mirror.Phase) =>
         Json.mkObj [("state", Mirror.phaseName phase)]) final.mirror.row),
     ("mirror_store", Json.mkObj
       [("stage_object", Json.bool final.mirror.staged),
        ("final_object", Json.bool final.mirror.final),
        ("catalogued", Json.bool final.mirror.catalogued),
        ("unknown_outcome", Json.bool final.mirror.unknown)])]

end Restore

/-! ## `registry-rollout`

```text
input:  {"placements": [N, ...], "writer": WRITER,
         "formats": [{"kind": KIND, "known": [N, ...],
                      "written": [{"version": N, "members": [N, ...]}, ...],
                      "schemas": [{"release": N, "version": N, "required": [N, ...],
                                   "permitted": [N, ...]}, ...]}, ...],
         "steps": [STEP, ...]}
KIND:   "publication" | "manifest" | "authority" | "index" | "channel" | "release"
      | "stage" | "mirror"
STEP:   {"op": "join" | "leave", "release": N}
      | {"op": "migrate", "release": N, "kind": KIND, "version": N}
      | {"op": "retireFormat", "kind": KIND, "version": N}
      | a step of the `registry` command, with "replica_release": N and, to
        create a publication, "publication_format": N and "manifest_format": N
      | {"row": "mirror", ...a step of `mirror-import`, "replica_release": N}
output: {"steps": [{"accepted": true}
                   | {"accepted": false, "row": S, "reason": S, "kind": KIND?}, ...],
         "accepts": [{"kind": KIND, "release": N, "versions": [N, ...]}, ...],
         "registered_releases": [N, ...],
         "formats": [{"kind": KIND, "in_use": [N, ...], "row_format": N | null}, ...],
         "publication_formats": [
           {"publication_id": N, "format_version": N, "manifest_format_version": N}, ...],
         "registry_publication_state": {...}, "registry_publications": [...],
         "registry_placement_publication_watermarks": [...],
         "registry_index": {...}, "channels": {...}, "staged_releases": {...},
         "mirror_import_objects": {"state": S} | null}
```

The replay starts from `Hub.Publish.RegistryRollout.State.initial placements
writer` with the standard timings: no replica, and every registry row in
format zero. A kind that `formats` does not list has the single format zero,
which every release reads. A release accepts a version of a kind when
`Hub.Lifecycle.Versions.parse`, with the kind as the family, reads a row
written under it; `accepts` prints the result for every listed kind and every
release a step or a schema names. `replica_release` is the release of the
replica taking a transaction (absent means zero); it has its own name because
`attest` already has a `release`. `row_format` is the format of a registry
row; a kind with a row per publication prints null there and its formats
under `publication_formats`. A refusal by the rollout has row `"rollout"` and
a constructor of `Hub.Publish.RegistryRollout.Refusal` or
`Hub.Lifecycle.Versions.Refusal`, with the kind of the unread row for
`unknownFormat`; any other refusal is printed as the `registry` and
`mirror-import` commands print it. -/

namespace Rollout

open Hub.Publish.RegistryRollout
open Hub.Lifecycle.Versions (Schema)

/-- The name of a kind of row. -/
def kindName : Kind → String
  | .publication => "publication"
  | .manifest => "manifest"
  | .authority => "authority"
  | .index => "index"
  | .channel => "channel"
  | .release => "release"
  | .stage => "stage"
  | .mirror => "mirror"

/-- A kind of row by name. -/
def parseKind (name : String) : Except String Kind :=
  match Kind.all.find? (fun kind => kindName kind == name) with
  | some kind => .ok kind
  | none => .error s!"unknown row kind: {name}"

/-- The formats of the input. A kind that is not listed has format zero
alone, with no members, which every release reads. -/
def parseFormats (j : Json) : Formats :=
  let listed := items j "formats"
  let entry := fun (kind : Kind) =>
    listed.find? fun f => fieldOr String f "kind" "" == kindName kind
  { known := fun kind =>
      match entry kind with
      | some f => fieldOr (List Nat) f "known" []
      | none => [0]
    written := fun kind version =>
      match entry kind with
      | some f =>
        match (items f "written").find? (fun w => nat w "version" == version) with
        | some w => fieldOr (List Nat) w "members" []
        | none => []
      | none => []
    schemas := fun kind release version =>
      match entry kind with
      | some f =>
        ((items f "schemas").find? fun x =>
          nat x "release" == release && nat x "version" == version).map fun x =>
            { required := fieldOr (List Nat) x "required" []
              permitted := fieldOr (List Nat) x "permitted" [] }
      | none => if version = 0 then some { required := [], permitted := [] } else none }

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let release := nat j "release"
  let replica := nat j "replica_release"
  let layer := if (fieldOpt String j "row").isSome then none else fieldOpt String j "op"
  match layer with
  | some "join" => return .join release
  | some "leave" => return .leave release
  | some "migrate" =>
    return .migrate release (← parseKind (← field String j "kind")) (nat j "version")
  | some "retireFormat" =>
    return .retireFormat (← parseKind (← field String j "kind")) (nat j "version")
  | _ =>
    let base ← parseBase j
    match base, fieldOpt Nat j "publication_format" with
    | .reg e, some version => return .create replica e version (nat j "manifest_format")
    | _, _ => return .act replica base

/-- A step's outcome. -/
def verdict : Except Refusal Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error (.registry why) => Registry.verdict (.error why)
  | .error (.mirror why) => Registry.refusalJson "mirror" (reprStr why)
  | .error (.rollout why) => Registry.refusalJson "rollout" (reprStr why)
  | .error (.unknownFormat kind) =>
    Json.mkObj [("accepted", Json.bool false), ("row", "rollout"), ("reason", "unknownFormat"),
      ("kind", kindName kind)]
  | .error why => Registry.refusalJson "rollout" (reprStr why)

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .create _ e _ _ | .act _ (.reg e) => Registry.idOf e
  | _ => none

/-- The release a step names, if it names one. -/
def releaseOf : Event → Option Nat
  | .join n | .leave n | .create n _ _ _ | .act n _ | .migrate n _ _ => some n
  | .retireFormat _ _ => none

/-- Replays registry transactions taken by replicas of different releases. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let writer := Authority.parseWriter (fieldOr Json j "writer" Json.null)
  let formats := parseFormats j
  let rel := formats.releases
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace rel .standard (State.initial placements writer) events
  let ids := (events.filterMap idOf).eraseDups
  let listed := Kind.all.filter fun kind =>
    (items j "formats").any fun f => fieldOr String f "kind" "" == kindName kind
  let schemaReleases : List Nat := (items j "formats").flatMap fun f =>
    (items f "schemas").map fun x => nat x "release"
  let releases : List Nat := (schemaReleases ++ events.filterMap releaseOf).eraseDups
  let accepts := listed.flatMap fun kind => releases.map fun (release : Nat) => Json.mkObj
    [("kind", kindName kind), ("release", release),
     ("versions", natsJson ((rel kind).accepts release))]
  return Json.mkObj <|
    [("steps", listJson verdict outcomes),
     ("accepts", Json.arr accepts.toArray),
     ("registered_releases", natsJson final.registered),
     ("formats", listJson (fun (kind : Kind) => Json.mkObj
       [("kind", kindName kind),
        ("in_use", natsJson (final.inuse kind)),
        ("row_format", if kind.keyed then Json.null else (final.format kind 0 : Json))])
       Kind.all),
     ("publication_formats", Json.arr (ids.filterMap fun id =>
       (final.reg.pub.phase id).map fun _ => Json.mkObj
         [("publication_id", id),
          ("format_version", final.format .publication id),
          ("manifest_format_version", final.format .manifest id)]).toArray)] ++
    registryJson placements ids final.reg ++
    [("mirror_import_objects",
       optJson (fun (phase : Hub.Publish.Mirror.Phase) =>
         Json.mkObj [("state", Mirror.phaseName phase)]) final.mirror.row)]

end Rollout

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("registry-restore", Restore.run), ("registry-rollout", Rollout.run)]

end Reference.Publish.RegistryRestore
