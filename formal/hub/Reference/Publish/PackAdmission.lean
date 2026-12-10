import Hub.Publish.PackAdmission
import Reference.Json
import Reference.Run

/-!
# Reference commands: pack admission

`pack-admission` replays steps of `Hub.Publish.PackAdmission`: two-tier bounded,
tenant-fair admission control for Git pack publication work. Like every command
in `Reference.Publish`, it prints for each step whether the model accepted it
and the refusal reason if not, followed by a deterministic projection of the
final admission state. A refused step leaves the state unchanged and replay
continues.
-/

open Lean

namespace Reference.Publish.PackAdmission

open Reference
open Hub.Publish.PackAdmission

/-! ## `pack-admission`

```text
input:  {"policy": {"bodyCap": N, "bodyPerTenantCap": N, "valCap": N,
                    "valPerTenantCap": N, "queueCap": N, "deadlineSecs": N},
         "steps": [STEP, ...]}
STEP:   {"op": "submit", "id": N, "tenant": S, "now": N}
      | {"op": "requestValidation" | "finishValidation" | "failValidation"
               | "failBodyOrPlacement" | "finishPlacement" | "cancel", "id": N}
      | {"op": "timeout", "id": N, "now": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "body_used": N,
         "val_used": N,
         "body_queue": [N, ...],
         "val_queue": [N, ...],
         "ops": [{"id": N, "tenant": S, "phase": S, "started_at": N}, ...]}
```

`policy` is optional; any omitted field defaults to
`Hub.Publish.PackAdmission.Policy.production`. Replay starts from
`Hub.Publish.PackAdmission.State.initial` with tenants represented as strings.
Refusal reasons are the constructor names of
`Hub.Publish.PackAdmission.Refusal`. -/

/-- The last component of a constructor's printed name. -/
def shortName (full : String) : String :=
  (full.splitOn ".").getLast?.getD full

/-- A step's outcome with the refusal shortened to the constructor's name. -/
def verdictJson {ε : Type} [Repr ε] : Except ε Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error why =>
    Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (shortName (reprStr why)))]

/-- A list of natural numbers as a JSON array. -/
def natsJson (values : List Nat) : Json :=
  listJson (fun (n : Nat) => (n : Json)) values

/-- The JSON name of a pack admission phase. -/
def phaseName : Phase → String
  | .waitingBody => "waitingBody"
  | .collectingBody => "collectingBody"
  | .waitingValidation => "waitingValidation"
  | .validating => "validating"
  | .placing => "placing"
  | .succeeded => "succeeded"
  | .failed => "failed"
  | .cancelled => "cancelled"
  | .timedOut => "timedOut"

/-- Parse the optional admission policy, defaulting omitted fields to
`Policy.production`. -/
def parsePolicy (j : Json) : Policy :=
  let p := fieldOr Json j "policy" Json.null
  { bodyCap := fieldOr Nat p "bodyCap" Policy.production.bodyCap
    bodyPerTenantCap := fieldOr Nat p "bodyPerTenantCap" Policy.production.bodyPerTenantCap
    valCap := fieldOr Nat p "valCap" Policy.production.valCap
    valPerTenantCap := fieldOr Nat p "valPerTenantCap" Policy.production.valPerTenantCap
    queueCap := fieldOr Nat p "queueCap" Policy.production.queueCap
    deadlineSecs := fieldOr Nat p "deadlineSecs" Policy.production.deadlineSecs }

/-- Parse one pack-admission step from JSON. -/
def parseStep (j : Json) : Except String (Event String) := do
  let op ← field String j "op"
  let id := nat j "id"
  match op with
  | "submit" =>
    let tenant ← field String j "tenant"
    return .submit id tenant (nat j "now")
  | "requestValidation" => return .requestValidation id
  | "finishValidation" => return .finishValidation id
  | "failValidation" => return .failValidation id
  | "failBodyOrPlacement" => return .failBodyOrPlacement id
  | "finishPlacement" => return .finishPlacement id
  | "cancel" => return .cancel id
  | "timeout" => return .timeout id (nat j "now")
  | other => throw s!"unknown pack-admission step: {other}"

/-- Render one tracked operation as JSON. -/
def opJson (op : Op String) : Json :=
  Json.mkObj
    [("id", op.id),
     ("tenant", op.tenant),
     ("phase", phaseName op.phase),
     ("started_at", op.startedAt)]

/-- Replay pack admission steps from `State.initial`. -/
def run (j : Json) : Except String Json := do
  let policy := parsePolicy j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace policy (State.initial : State String) events
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("body_used", final.bodyUsed),
     ("val_used", final.valUsed),
     ("body_queue", natsJson final.bodyQueue),
     ("val_queue", natsJson final.valQueue),
     ("ops", listJson opJson final.ops)]

/-- The `pack-admission` command. -/
def command : Command := ("pack-admission", run)

/-- The commands this module adds to `hub-model`. -/
def commands : List Command := [command]

end Reference.Publish.PackAdmission
