import Hub.Control.Quota
import Reference.Control.Common

/-!
# Reference command `quota`: quota

```text
input:  {"caps": [{"meter": S, "cap": N}, ...], "steps": [STEP, ...]}
STEP:   {"op": "charge",  "meter": S, "id": N, "amount": N}
      | {"op": "reserve", "meter": S, "id": N, "amount": N, "expires": N}
      | {"op": "commit",  "id": N}
      | {"op": "release", "id": N}
      | {"op": "reap",    "id": N, "now": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "org_usage": [{"meter": S, "used": N, "cap": N | null, "owed": N}, ...],
         "charges": [{"id": N, "meter": S, "amount": N, "reserved_until": N | null}, ...]}
```

A meter not listed in `caps` is unlimited. `amount` defaults to one, which is
a counted row. `org_usage` lists every meter the input names: `used` is the
usage counter row and `owed` the sum of the live charges, which the model
proves equal. `charges` is oldest first. Reasons are `duplicateCharge`,
`overCap`, `noSuchCharge`, `notReserved`, `notExpired`. -/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson strings)

namespace Quota

open Hub.Control.Quota

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .duplicateCharge => "duplicateCharge"
  | .overCap => "overCap"
  | .noSuchCharge => "noSuchCharge"
  | .notReserved => "notReserved"
  | .notExpired => "notExpired"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String) := do
  let op ← field String j "op"
  let amount := fieldOr Nat j "amount" 1
  match op with
  | "charge" => return .charge (← field String j "meter") (nat j "id") amount
  | "reserve" => return .reserve (← field String j "meter") (nat j "id") amount (nat j "expires")
  | "commit" => return .commit (nat j "id")
  | "release" => return .release (nat j "id")
  | "reap" => return .reap (nat j "id") (nat j "now")
  | other => throw s!"unknown quota step: {other}"

/-- Replays quota steps from nothing charged. -/
def run (j : Json) : Except String Json := do
  let capList ← (items j "caps").mapM fun c => do
    return ((← field String c "meter"), nat c "cap")
  let caps : String → Option Nat := fun meter => capList.lookup meter
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace caps State.initial events
  let meters := (capList.map (·.1) ++ events.filterMap fun
    | .charge meter _ _ => some meter
    | .reserve meter _ _ _ => some meter
    | _ => none).eraseDups
  let usage := meters.map fun (meter : String) =>
    Json.mkObj
      [("meter", meter), ("used", final.usage meter),
       ("cap", optJson (fun (n : Nat) => n) (caps meter)), ("owed", owed final.charges meter)]
  let charges := final.charges.reverse.map fun c =>
    Json.mkObj
      [("id", c.id), ("meter", c.meter), ("amount", c.amount),
       ("reserved_until", optJson (fun (n : Nat) => n) c.reservedUntil)]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("org_usage", Json.arr usage.toArray), ("charges", Json.arr charges.toArray)]

/-- The command this module adds to `hub-model`. -/
def commands : List Reference.Command := [("quota", run)]

end Quota

end Reference.Control
