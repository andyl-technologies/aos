import Hub.Publish.RegistryCounterexample
import Reference.Publish.Core

/-!
# Reference commands: one registry

`registry` replays transactions of `Hub.Publish.Registry`: the write
authority, the manifest sessions, the publications, the index, one channel,
the release chain, and one staged release as rows of one registry, where a
step of one row commits together with the steps of the other rows it implies.
The step syntax of each row is the syntax of that row's own command; a step
says which row it addresses with `"row"`.
-/

open Lean

namespace Reference.Publish.Registry

open Hub.Publish
open Hub.Publish.Registry

/-! ## `registry`

```text
input:  {"placements": [N, ...], "writer": WRITER, "steps": [STEP, ...]}
STEP:   {"row": "authority", ...a step of `write-authority`}
      | {"row": "manifest", "publication": N, ...a step of `publication-manifest`}
      | {"row": "publication", ...a step of `publication`}
      | {"row": "index", ...a step of `index`}
      | {"row": "release", ...a step of `release-chain`}
      | {"row": "stage", ...a step of `staged-release`}
      | {"op": "attest", "release": N}
      | {"op": "advance" | "deactivate", "expected": N, "target": N}
      | {"op": "ledgerAdvance", "prior": N, "bundle": N, "expected": N, "target": N}
      | {"op": "stageEdit", "id": N, "required": [N, ...], "now": N}
      | {"op": "stageFreeze", "now": N}
output: {"steps": [{"accepted": true}
                   | {"accepted": false, "row": S, "reason": S}, ...],
         "surface_write_authorities": {
           "reconciliation_state": S, "observed_placement": N | null,
           "writes_in_flight": N, "effective_writer": N | null},
         "registry_publication_state": {
           "current_publication_id": N | null, "pointer_publication_id": N | null,
           "pointer_epoch": N},
         "registry_publications": [
           {"publication_id": N, "state": S | null, "holds_ticket": B,
            "manifest_sealed": B, "release_chain": S}, ...],
         "registry_placement_publication_watermarks": [
           {"placement_id": N, "mutable_publication_id": N | null,
            "store_pointer": N | null, "servable": B}, ...],
         "registry_index": {"generation": N, "state": S, "busy": B, "head": N, "source": N},
         "channels": {"frontier": N | null, "floor": N, "resource_version": N},
         "release_chain": {"ledger_generation": N, "timestamp_version": N},
         "staged_releases": {"state": S | null, "publication_id": N | null,
                             "publication_state": S, "indexed": B}}
```

The replay starts from `Hub.Publish.Registry.State.initial placements writer`
with the standard timings: no publication, the first writer requested and not
yet confirmed, a new draft stage bound to no publication. A refused step
names the row that refused it (`"join"` when a condition between rows failed)
and that row's reason: a constructor of the row's own `Refusal`, or of
`Hub.Publish.Registry.Refusal` for a join. `registry_publications` lists
every publication a step named, in order of first mention. `release_chain` is
the release chain's record of the publication's fate. -/

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  match fieldOpt String j "row" with
  | some "authority" => return .authority (← Authority.parseStep j)
  | some "manifest" => return .manifest (nat j "publication") (← Manifest.parseStep j)
  | some "publication" => return .publication (← Publication.parseStep j)
  | some "index" => return .index (← Index.parseStep j)
  | some "release" => return .release (← Release.parseStep j)
  | some "stage" => return .staged (← Staged.parseStep j)
  | some other => throw s!"unknown registry row: {other}"
  | none =>
    let op ← field String j "op"
    match op with
    | "attest" => return .attest (nat j "release")
    | "advance" => return .advance (nat j "expected") (nat j "target")
    | "deactivate" => return .deactivate (nat j "expected")
    | "ledgerAdvance" =>
      return .ledgerAdvance (nat j "prior") (nat j "bundle") (nat j "expected") (nat j "target")
    | "stageEdit" =>
      return .stageEdit (nat j "id") (fieldOr (List Nat) j "required" []) (nat j "now")
    | "stageFreeze" => return .stageFreeze (nat j "now")
    | other => throw s!"unknown registry step: {other}"

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .publication e => Publication.idOf e
  | .manifest id _ => some id
  | .stageEdit id _ _ => some id
  | _ => none

/-- A refusal as the row that refused and that row's reason. -/
def refusalJson (row reason : String) : Json :=
  Json.mkObj [("accepted", Json.bool false), ("row", Json.str row),
    ("reason", Json.str (shortName reason))]

/-- A step's outcome. -/
def verdict : Except Refusal Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error (.publication why) => refusalJson "publication" (reprStr why)
  | .error (.authority why) => refusalJson "authority" (reprStr why)
  | .error (.manifest why) => refusalJson "manifest" (reprStr why)
  | .error (.index why) => refusalJson "index" (reprStr why)
  | .error (.channel why) => refusalJson "channel" (reprStr why)
  | .error (.release why) => refusalJson "release" (reprStr why)
  | .error (.staged why) => refusalJson "stage" (reprStr why)
  | .error why => refusalJson "join" (reprStr why)

/-- The release chain's record of a publication's fate. -/
def fateName : Release.PubState → String
  | .preparing => "undecided"
  | .committed => "committed"
  | .failed => "failed"

/-- Replays registry transactions. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let writer := Authority.parseWriter (fieldOr Json j "writer" Json.null)
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace .standard (State.initial placements writer) events
  let ids := (events.filterMap idOf).eraseDups
  return Json.mkObj
    [("steps", listJson verdict outcomes),
     ("surface_write_authorities", Json.mkObj
       [("reconciliation_state", Authority.reconName final.auth.recon),
        ("observed_placement",
          optNat (final.auth.observed.map fun (w : Hub.Publish.Authority.Writer) => w.placement)),
        ("writes_in_flight", final.auth.inflight),
        ("effective_writer", optNat (Hub.Publish.Authority.effective final.auth))]),
     ("registry_publication_state", Json.mkObj
       [("current_publication_id", optNat final.pub.head),
        ("pointer_publication_id", optNat final.pub.slot),
        ("pointer_epoch", final.pub.epoch)]),
     ("registry_publications", listJson (fun (id : Nat) => Json.mkObj
       [("publication_id", id),
        ("state", optJson (fun phase => Json.str (Publication.phaseName phase))
          (final.pub.phase id)),
        ("holds_ticket", Json.bool (decide (id ∈ final.live))),
        ("manifest_sealed", Json.bool (decide (sealed (final.manifest id)))),
        ("release_chain", fateName (final.release.publication id))]) ids),
     ("registry_placement_publication_watermarks", listJson (fun (p : Nat) => Json.mkObj
       [("placement_id", p),
        ("mutable_publication_id", optNat (final.pub.wm p).mutable),
        ("store_pointer", optNat (final.pub.pointer p)),
        ("servable", Json.bool (decide (Hub.Publish.Publication.servable final.pub p)))])
       placements),
     ("registry_index", Json.mkObj
       [("generation", final.index.generation),
        ("state", Index.statusName final.index.status),
        ("busy", Json.bool final.index.busy),
        ("head", final.index.head),
        ("source", final.index.source)]),
     ("channels", Json.mkObj
       [("frontier", optNat final.channel.frontier),
        ("floor", final.channel.floor),
        ("resource_version", final.channel.version)]),
     ("release_chain", Json.mkObj
       [("ledger_generation", final.release.ledger.length),
        ("timestamp_version", final.release.timestamps.length)]),
     ("staged_releases", Json.mkObj
       [("state", optJson (fun phase => Json.str (Staged.phaseName phase)) final.stage.phase),
        ("publication_id", optNat final.stagePub),
        ("publication_state", Staged.progressName final.stage.publication),
        ("indexed", Json.bool final.stage.indexed)])]

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command := [("registry", run)]

end Reference.Publish.Registry
