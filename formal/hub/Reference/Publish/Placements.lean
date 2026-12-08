import Hub.Publish.PlacementsCounterexample
import Reference.Publish.Upkeep

/-!
# Reference commands: registry placements

`registry-placements` replays steps of `Hub.Publish.Placements`: every step
of the `publication-upkeep` command together with attaching, draining,
reattaching, and removing a placement of the registry. Like every command of
`Reference.Publish`, it prints for each step whether the model accepted it
and why not, then a projection of the final state named after the Hub's
tables and columns. A refused step changes nothing and the replay continues.
-/

open Lean

namespace Reference.Publish.Placements

open Hub.Publish.Placements
open Hub.Publish.Publication (Timing servable)

/-! ## `registry-placements`

```text
input:  {"placements": [N, ...], "timing": {"prepareTtl": N, "pointerTtl": N},
         "steps": [STEP, ...]}
STEP:   any STEP of the `publication-upkeep` command
      | {"op": "attach" | "drain" | "reattach" | "remove", "placement": N}
      | {"op": "relocate", "placement": N, "object": N}
      | {"op": "carry", "id": N, "placement": N, "object": N}
      | {"op": "setWriter", "placement": N | null}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "registry_publication_state": {
           "current_publication_id": N | null, "pointer_publication_id": N | null,
           "next_generation": N},
         "effective_writer": N | null,
         "registry_publications": [
           {"publication_id": N, "state": S, "parent_publication_id": N | null,
            "objects": [N, ...], "required_placements": [N, ...], "pin_count": N}, ...],
         "registry_placements": [
           {"placement_id": N, "state": "attached" | "draining" | "removed" | null,
            "mutable_publication_id": N | null, "catching_publication_id": N | null,
            "servable": B, "routable": B, "eligible": B,
            "recorded_objects": [N, ...], "stored_objects": [N, ...]}, ...]}
```

The replay starts from a registry with the given placements attached, no
publication, and no effective writer. `timing` defaults to
`Hub.Publish.Publication.Timing.standard`. `registry_placements` lists the
initial placements and every placement a membership step named, in order of
first mention; a `state` of null means the id was never attached.
`recorded_objects` lists the objects some presence or copy record says the
placement holds, among the objects of the publications a step named;
`stored_objects` lists the objects in its store. A reason is a constructor of
`Hub.Publish.Placements.Refusal`, or, when a layer below refuses the step,
that layer's reason. -/

/-- One step of the input: a membership step, or else a step of the layers
below. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let p := nat j "placement"
  match op with
  | "attach" => return .attach p
  | "drain" => return .drain p
  | "reattach" => return .reattach p
  | "remove" => return .remove p
  | "relocate" => return .relocate p (nat j "object")
  | "carry" => return .carry (nat j "id") p (nat j "object")
  | "setWriter" => return .setWriter (fieldOpt Nat j "placement")
  | _ => return .up (← Reference.Publish.Upkeep.parseStep j)

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .up e => Reference.Publish.Upkeep.idOf e
  | .carry id _ _ => some id
  | _ => none

/-- The placement a membership step names, if it names one. -/
def placementOf : Event → Option Nat
  | .attach p | .drain p | .reattach p | .remove p | .relocate p _ => some p
  | .setWriter w => w
  | _ => none

/-- A step's outcome. A refusal by a layer below is printed as that layer's
reason. -/
def verdict : Except Refusal Unit → Json
  | .error (.up why) => Reference.Publish.Upkeep.verdict (.error why)
  | other => verdictJson other

/-- Replays membership steps. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let t := fieldOr Json j "timing" Json.null
  let tm : Timing :=
    { prepareTtl := fieldOr Nat t "prepareTtl" Timing.standard.prepareTtl
      pointerTtl := fieldOr Nat t "pointerTtl" Timing.standard.pointerTtl }
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm (State.initial placements) events
  let rows := final.up.pub
  let ids := (events.filterMap idOf).eraseDups
  let publications := ids.filterMap fun id =>
    (rows.phase id).map fun phase =>
      let pub := rows.pubs id
      Json.mkObj
        [("publication_id", id),
         ("state", Publication.phaseName phase),
         ("parent_publication_id", optNat pub.parent),
         ("objects", natsJson pub.objects.reverse),
         ("required_placements", natsJson pub.required),
         ("pin_count", final.up.pins.count id)]
  let named := (placements ++ events.filterMap placementOf).eraseDups
  let recorded (p : Nat) : List Nat :=
    ((ids.flatMap fun id => (rows.pubs id).present) ++ final.up.received).filterMap
      (fun (x : Nat × Nat) => if x.1 = p then some x.2 else none) |>.eraseDups
  let stored (p : Nat) : List Nat :=
    (final.stored.filterMap fun (x : Nat × Nat) => if x.1 = p then some x.2 else none).eraseDups
  let membership (p : Nat) : Json :=
    if p ∈ final.removed then "removed"
    else if p ∈ final.draining then "draining"
    else if p ∈ rows.placements then "attached"
    else Json.null
  return Json.mkObj
    [("steps", listJson verdict outcomes),
     ("registry_publication_state", Json.mkObj
       [("current_publication_id", optNat rows.head),
        ("pointer_publication_id", optNat rows.slot),
        ("next_generation", final.up.minted)]),
     ("effective_writer", optNat final.writer),
     ("registry_publications", Json.arr publications.toArray),
     ("registry_placements", listJson (fun (p : Nat) => Json.mkObj
       [("placement_id", p),
        ("state", membership p),
        ("mutable_publication_id", optNat (rows.wm p).mutable),
        ("catching_publication_id", optNat (final.up.catching p)),
        ("servable", Json.bool (decide (servable rows p))),
        ("routable", Json.bool (decide (routable final p))),
        ("eligible", Json.bool (decide (eligible final p))),
        ("recorded_objects", natsJson (recorded p).reverse),
        ("stored_objects", natsJson (stored p).reverse)]) named)]

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command := [("registry-placements", run)]

end Reference.Publish.Placements
