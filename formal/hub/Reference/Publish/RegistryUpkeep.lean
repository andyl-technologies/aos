import Hub.Publish.RegistryUpkeepCounterexample
import Reference.Publish.Registry

/-!
# Reference commands: one registry, with retention

`registry-upkeep` replays transactions of `Hub.Publish.RegistryUpkeep`: the
transactions of `registry`, and the retention steps that delete retired
publications, ledger rows, timestamp rows, attestations, and snapshots. A
publication is pinned by the rows of the registry that name it, and the
output lists them.
-/

open Lean

namespace Reference.Publish.RegistryUpkeep

open Hub.Publish
open Hub.Publish.RegistryUpkeep

/-! ## `registry-upkeep`

```text
input:  {"placements": [N, ...], "writer": WRITER, "steps": [STEP, ...]}
STEP:   ...a step of `registry`
      | {"op": "prune", "id": N}
      | {"op": "pruneLedger", "generation": N}
      | {"op": "pruneTimestamp", "version": N}
      | {"op": "forget", "release": N}
      | {"op": "retain"}
      | {"op": "dropSnapshot", "publication": N}
output: {"steps": [{"accepted": true}
                   | {"accepted": false, "row": S, "reason": S, "by": S?}, ...],
         "registry_publication_state": {
           "current_publication_id": N | null, "pointer_publication_id": N | null,
           "next_generation": N},
         "registry_publications": [
           {"publication_id": N, "state": S | null, "referenced_by": [S, ...]}, ...],
         "channels": {"frontier": N | null, "floor": N, "floor_generation": N | null,
                      "ledger_generation": N},
         "channel_attestations": [{"release": N, "publication_id": N | null}, ...],
         "release_channel_advances": [
           {"new_generation": N, "bundle": N, "publication_id": N | null}, ...],
         "timestamp_version": N,
         "timestamp_publications": [{"timestamp_version": N, "publication_id": N}, ...],
         "release_artifact_snapshots": [
           {"publication_id": N, "ledger_generation": N, "timestamp_version": N}, ...],
         "staged_releases": {"publication_id": N | null}}
```

The replay starts from `Hub.Publish.RegistryUpkeep.State.initial placements
writer` with the standard timings. A step of `registry` is refused with row
`"retention"` when the generation counter or a missing publication row
refuses it, and otherwise as that command refuses it. A
retention step is refused with row `"retention"` and a constructor of
`Hub.Publish.RegistryUpkeep.Refusal`; a `referenced` refusal names the first
kind of reference in `"by"`, and a refused `forget` gives the channel's
reason. `registry_publications` lists every publication a step named, as
stored: a pruned publication has state `null`. `referenced_by` lists the
kinds of row that name it. The ledger, timestamp, and attestation lists are
the retained rows, newest first. -/

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  match fieldOpt String j "row", fieldOpt String j "op" with
  | none, some "prune" => return .prune (nat j "id")
  | none, some "pruneLedger" => return .pruneLedger (nat j "generation")
  | none, some "pruneTimestamp" => return .pruneTimestamp (nat j "version")
  | none, some "forget" => return .forget (nat j "release")
  | none, some "retain" => return .retain
  | none, some "dropSnapshot" => return .dropSnapshot (nat j "publication")
  | _, _ => return .registry (← Registry.parseStep j)

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .registry e => Registry.idOf e
  | .prune id => some id
  | .dropSnapshot id => some id
  | _ => none

/-- The name of a kind of reference. -/
def referenceName : Reference → String
  | .head => "head"
  | .stage => "stage"
  | .attestation => "attestation"
  | .timestamp => "timestamp"
  | .ledger => "ledger"
  | .snapshot => "snapshot"

/-- A refusal by retention. -/
def refusalJson (row reason : String) : Json :=
  Json.mkObj [("accepted", Json.bool false), ("row", Json.str row),
    ("reason", Json.str (shortName reason))]

/-- A step's outcome. -/
def verdict : Except Refusal Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error (.registry why) => Registry.verdict (.error why)
  | .error (.referenced kind) =>
    Json.mkObj [("accepted", Json.bool false), ("row", Json.str "retention"),
      ("reason", Json.str "referenced"), ("by", Json.str (referenceName kind))]
  | .error (.attestation why) => refusalJson "channel" (reprStr why)
  | .error why => refusalJson "retention" (reprStr why)

/-- The kinds of row that name a publication. -/
def referencedBy (s : State) (id : Nat) : List String :=
  (if id ∈ headRefs s then ["head"] else []) ++ (if id ∈ stageRefs s then ["stage"] else []) ++
    (if id ∈ channelRefs s then ["attestation"] else []) ++
    (if id ∈ stampRefs s then ["timestamp"] else []) ++
    (if id ∈ ledgerRefs s then ["ledger"] else []) ++
    (if id ∈ snapRefs s then ["snapshot"] else [])

/-- Replays registry transactions and retention steps. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let writer := Authority.parseWriter (fieldOr Json j "writer" Json.null)
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace .standard (State.initial placements writer) events
  let ids := (events.filterMap idOf).eraseDups
  return Json.mkObj
    [("steps", listJson verdict outcomes),
     ("registry_publication_state", Json.mkObj
       [("current_publication_id", optNat final.reg.pub.head),
        ("pointer_publication_id", optNat final.reg.pub.slot),
        ("next_generation", final.minted)]),
     ("registry_publications", listJson (fun (id : Nat) => Json.mkObj
       [("publication_id", id),
        ("state", optJson (fun phase => Json.str (Publication.phaseName phase))
          ((rows final).phase id)),
        ("referenced_by", listJson Json.str (referencedBy final id))]) ids),
     ("channels", Json.mkObj
       [("frontier", optNat final.reg.channel.frontier),
        ("floor", final.reg.channel.floor),
        ("floor_generation", optNat final.floorGen),
        ("ledger_generation", final.reg.release.ledger.length)]),
     ("channel_attestations", listJson (fun (r : Nat) => Json.mkObj
       [("release", r),
        ("publication_id", optNat ((final.sources.find? fun row => row.1 == r).map fun row =>
          row.2))]) final.reg.channel.attested.eraseDups),
     ("release_channel_advances", listJson (fun (a : Hub.Publish.Release.Advance) => Json.mkObj
       [("new_generation", a.next), ("bundle", a.bundle),
        ("publication_id", optNat (final.bundlePub a.bundle))]) (keptLedger final)),
     ("timestamp_version", final.reg.release.timestamps.length),
     ("timestamp_publications", listJson (fun (t : Hub.Publish.Release.Timestamp) => Json.mkObj
       [("timestamp_version", t.version), ("publication_id", t.publication)])
       (keptStamps final)),
     ("release_artifact_snapshots", listJson (fun (x : Snap) => Json.mkObj
       [("publication_id", x.publication), ("ledger_generation", x.generation),
        ("timestamp_version", x.version)]) final.snaps),
     ("staged_releases", Json.mkObj [("publication_id", optNat final.reg.stagePub)])]

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command := [("registry-upkeep", run)]

end Reference.Publish.RegistryUpkeep
