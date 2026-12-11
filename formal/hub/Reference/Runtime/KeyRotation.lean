import Hub.Runtime.KeyRotation
import Reference.Json
import Reference.Run

/-!
# Reference command: `key-rotation`

Replays zero-downtime dual-key rotation steps against `Hub.Runtime.KeyRotation`.

```text
input:  {"initial": S, "steps": [STEP, ...]}
STEP:   {"op": "rotate", "next": S}
      | {"op": "retire"}
      | {"op": "verify", "signer": S}
      | {"op": "sign"}
output: {"steps": [RESULT, ...],
         "active": S,
         "previous": S | null,
         "retired": [S, ...]}
```
-/

open Lean

namespace Reference.Runtime.KeyRotation

open Hub.Runtime.KeyRotation

/-- The name of a rotation refusal. -/
def refusalName : Refusal → String
  | .overlapInProgress => "overlapInProgress"
  | .keyReused => "keyReused"
  | .noPreviousKey => "noPreviousKey"

/-- Replays one step, updating the keyring on accepted mutations. -/
def replayStep (kr : Keyring) (j : Json) : Except String (Json × Keyring) := do
  match ← field String j "op" with
  | "rotate" =>
    let next ← field String j "next"
    match check kr (.rotate next) with
    | .ok () => pure (Json.mkObj [("accepted", true)], apply kr (.rotate next))
    | .error why => pure (Json.mkObj [("accepted", false), ("reason", refusalName why)], kr)
  | "retire" =>
    match check kr .retire with
    | .ok () => pure (Json.mkObj [("accepted", true)], apply kr .retire)
    | .error why => pure (Json.mkObj [("accepted", false), ("reason", refusalName why)], kr)
  | "verify" =>
    let signer ← field String j "signer"
    pure (Json.mkObj [("verified", verify kr signer)], kr)
  | "sign" =>
    pure (Json.mkObj [("signer", sign kr)], kr)
  | other => throw s!"unknown key-rotation op: {other}"

/-- Replays a sequence of key-rotation steps. -/
def run (j : Json) : Except String Json := do
  let initial ← field String j "initial"
  let start := Keyring.initial initial
  let (results, final) ← (items j "steps").foldlM
    (fun (acc : List Json × Keyring) step => do
      let (out, next) ← replayStep acc.2 step
      pure (out :: acc.1, next))
    ([], start)
  pure <| Json.mkObj
    [("steps", Json.arr results.reverse.toArray),
     ("active", final.active),
     ("previous", optJson Json.str final.previous),
     ("retired", listJson Json.str final.retired.reverse)]

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("key-rotation", run)]

end Reference.Runtime.KeyRotation
