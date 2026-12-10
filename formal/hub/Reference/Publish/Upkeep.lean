import Hub.Publish.UpkeepCounterexample
import Reference.Publish.Core

/-!
# Reference commands: publication upkeep

`publication-upkeep` replays steps of `Hub.Publish.Upkeep`: the publication
protocol of the `publication` command together with pruning of retired
publications and the catch-up of placements that do not serve the head. Like
every command of `Reference.Publish`, it prints for each step whether the
model accepted it and why not, then a projection of the final state named
after the Hub's tables and columns. A refused step changes nothing and the
replay continues.
-/

open Lean

namespace Reference.Publish.Upkeep

open Hub.Publish.Upkeep
open Hub.Publish.Publication (Timing OpStatus servable)

/-! ## `publication-upkeep`

```text
input:  {"placements": [N, ...], "timing": {"prepareTtl": N, "pointerTtl": N},
         "steps": [STEP, ...]}
STEP:   any STEP of the `publication` command
      | {"op": "pin" | "unpin" | "prune", "id": N}
      | {"op": "copyObject", "placement": N, "object": N}
      | {"op": "catchBegin" | "catchDispatch" | "catchLand" | "catchLose" | "catchSettle"
               | "catchFinish" | "catchAbort", "placement": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "registry_publication_state": {
           "current_publication_id": N | null, "pointer_publication_id": N | null,
           "pointer_epoch": N, "next_generation": N},
         "registry_publications": [
           {"publication_id": N, "state": S, "parent_publication_id": N | null,
            "objects": [N, ...], "required_placements": [N, ...], "pin_count": N}, ...],
         "pruned_publication_ids": [N, ...],
         "registry_placement_object_copies": [{"placement": N, "object": N}, ...],
         "registry_placement_publication_watermarks": [
           {"placement_id": N, "mutable_publication_id": N | null,
            "pending_publication_id": N | null, "restore_publication_id": N | null,
            "catching_publication_id": N | null,
            "catch_effect": "flying" | "landed" | "lost" | null,
            "store_pointer": N | null, "servable": B, "holds_head_objects": B}, ...]}
```

The replay starts from a registry with no publication. `timing` defaults to
`Hub.Publish.Publication.Timing.standard`. `registry_publications` lists every
publication a step named that still has a row, in order of first mention;
`pruned_publication_ids` lists those a step named whose id is below
`next_generation` and has no row. `holds_head_objects` says whether the
placement holds every object the current head declares, through the head's
presence records or a recorded copy. A reason is a constructor of
`Hub.Publish.Upkeep.Refusal`, or, when the publication protocol itself
refuses the step, a constructor of `Hub.Publish.Publication.Refusal`. -/

/-- One step of the input: a step of the layer, or else a step of the
publication protocol. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let id := nat j "id"
  let p := nat j "placement"
  match op with
  | "pin" => return .pin id
  | "unpin" => return .unpin id
  | "prune" => return .prune id
  | "copyObject" => return .copyObject p (nat j "object")
  | "catchBegin" => return .catchBegin p
  | "catchDispatch" => return .catchDispatch p
  | "catchLand" => return .catchLand p
  | "catchLose" => return .catchLose p
  | "catchSettle" => return .catchSettle p
  | "catchFinish" => return .catchFinish p
  | "catchAbort" => return .catchAbort p
  | _ => return .base (← Publication.parseStep j)

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .base e => Publication.idOf e
  | .pin id | .unpin id | .prune id => some id
  | _ => none

/-- A step's outcome. A refusal by the publication protocol is printed as
that protocol's reason. -/
def verdict : Except Refusal Unit → Json
  | .error (.base why) => verdictJson (ε := Hub.Publish.Publication.Refusal) (.error why)
  | other => verdictJson other

/-- The name of a pointer write's status. -/
def statusName : OpStatus → String
  | .flying => "flying"
  | .landed => "landed"
  | .lost => "lost"

/-- Replays upkeep steps. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let t := fieldOr Json j "timing" Json.null
  let tm : Timing :=
    { prepareTtl := fieldOr Nat t "prepareTtl" Timing.standard.prepareTtl
      pointerTtl := fieldOr Nat t "pointerTtl" Timing.standard.pointerTtl }
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm (State.initial placements) events
  let ids := (events.filterMap idOf).eraseDups
  let publications := ids.filterMap fun id =>
    (final.pub.phase id).map fun phase =>
      let pub := final.pub.pubs id
      Json.mkObj
        [("publication_id", id),
         ("state", Publication.phaseName phase),
         ("parent_publication_id", optNat pub.parent),
         ("objects", natsJson pub.objects.reverse),
         ("required_placements", natsJson pub.required),
         ("pin_count", final.pins.count id)]
  let pruned := ids.filter fun id => (final.pub.phase id).isNone && decide (id < final.minted)
  return Json.mkObj
    [("steps", listJson verdict outcomes),
     ("registry_publication_state", Json.mkObj
       [("current_publication_id", optNat final.pub.head),
        ("pointer_publication_id", optNat final.pub.slot),
        ("pointer_epoch", final.pub.epoch),
        ("next_generation", final.minted)]),
     ("registry_publications", Json.arr publications.toArray),
     ("pruned_publication_ids", natsJson pruned),
     ("registry_placement_object_copies", listJson (fun (po : Nat × Nat) =>
       Json.mkObj [("placement", po.1), ("object", po.2)]) final.received.reverse),
     ("registry_placement_publication_watermarks", listJson (fun (p : Nat) => Json.mkObj
       [("placement_id", p),
        ("mutable_publication_id", optNat (final.pub.wm p).mutable),
        ("pending_publication_id", optNat (final.pub.wm p).pending),
        ("restore_publication_id", optNat (final.pub.wm p).restore),
        ("catching_publication_id", optNat (final.catching p)),
        ("catch_effect", optJson (fun status => Json.str (statusName status)) (final.cop p)),
        ("store_pointer", optNat (final.pub.pointer p)),
        ("servable", Json.bool (decide (servable final.pub p))),
        ("holds_head_objects", Json.bool (decide (headOn final p)))]) placements)]

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command := [("publication-upkeep", run)]

end Reference.Publish.Upkeep
