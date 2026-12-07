import Hub.Control.Operation
import Reference.Control.Common

/-!
# Reference command `topology-operation`: topology operations

```text
input:  {"timing": {"lease": N, "backoffBase": N, "backoffCap": N, "maxAttempts": N,
                    "maxClaims": N, "retention": N},
         "steps": [STEP, ...]}
STEP:   {"op": "submit",    "kind": "reconcile" | "pin" | "activate", "target": S, "needs": [N]}
      | {"op": "release",   "id": N}
      | {"op": "claim",     "id": N, "worker": S, "now": N}
      | {"op": "heartbeat", "id": N, "claim": N, "now": N}
      | {"op": "complete",  "id": N, "claim": N, "result": "done" | "moved" | "released", "now": N}
      | {"op": "fail",      "id": N, "claim": N, "now": N}
      | {"op": "lapse",     "id": N, "now": N}
      | {"op": "cascade",   "id": N, "now": N}
      | {"op": "prune",     "id": N, "now": N}
      | {"op": "crash",     "worker": S}
      | {"op": "child",     "id": N, "claim": N}
      | {"op": "advance",   "target": S}
      | {"op": "cancel",    "id": N, "key": S, "now": N}
      | {"op": "retry",     "id": N, "key": S}
      | {"op": "work-abandon", "id": N, "now": N}
      | {"op": "work-submit",  "id": N, "kind": S, "target": S, "needs": [N]}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "topology_operations": [{"id": N, "kind": S, "target": S, "target_generation": N,
                                  "needs": [N], "state": "pending" | "running" | "succeeded"
                                    | "failed" | "cancelled",
                                  "owner": S | null, "lease_expires_at": N | null,
                                  "retry_after": N | null, "result": S | null,
                                  "attempts": N, "claims": N, "finished_at": N | null,
                                  "retried_by": N | null}, ...],
         "child_actions": [{"operation_id": N, "claim": N, "target": S, "generation": N}, ...],
         "desired_generation": [{"target": S, "generation": N}, ...],
         "topology_operation_mutations": [{"operation_id": N, "idempotency_key": S,
                                           "outcome": "cancelled" | "retried",
                                           "successor": N | null}, ...]}
```

`timing` defaults field by field to the operation constants. Operation ids
are assigned from zero in order of creation, by `submit` and by `retry`.
`work-abandon` and `work-submit` are a controller presenting the job
protocol's raw abandon or submit as its own work, bypassing `cancel` and
`submit`; the model refuses both in every state (`notWorkerStep`).
`child_actions` is every accepted child action, oldest first.
`topology_operation_mutations` lists the (operation, key) pairs the steps
name that are recorded. Reasons are the job protocol's (see the `job`
command) and `notWorkerStep`, `noSuchOperation`, `claimLost`,
`staleGeneration`, `keyReplayed`, `alreadyTerminal`, `notFailed`,
`alreadyRetried`. -/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson strings)

namespace TopologyOperation

open Hub.Control.Operation

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .job why => Reference.Coordination.Job.refusalName why
  | .notWorkerStep => "notWorkerStep"
  | .noSuchOperation => "noSuchOperation"
  | .claimLost => "claimLost"
  | .staleGeneration => "staleGeneration"
  | .keyReplayed => "keyReplayed"
  | .alreadyTerminal => "alreadyTerminal"
  | .notFailed => "notFailed"
  | .alreadyRetried => "alreadyRetried"

/-- The timing an input names, defaulting to the operation constants. -/
def parseTiming (j : Json) : Hub.Job.Timing :=
  let t := fieldOr Json j "timing" Json.null
  { lease := fieldOr Nat t "lease" Timing.operation.lease
    backoffBase := fieldOr Nat t "backoffBase" Timing.operation.backoffBase
    backoffCap := fieldOr Nat t "backoffCap" Timing.operation.backoffCap
    maxAttempts := fieldOr Nat t "maxAttempts" Timing.operation.maxAttempts
    maxClaims := fieldOr Nat t "maxClaims" Timing.operation.maxClaims
    retention := fieldOr Nat t "retention" Timing.operation.retention }

/-- A kind from its name. -/
def parseKind : String → Except String Kind
  | "reconcile" => return .reconcile
  | "pin" => return .pin
  | "activate" => return .activate
  | other => throw s!"unknown operation kind: {other}"

/-- The name of a kind. -/
def kindName : Kind → String
  | .reconcile => "reconcile"
  | .pin => "pin"
  | .activate => "activate"

/-- A result from its name. -/
def parseResult : String → Except String Result
  | "done" => return .done
  | "moved" => return .moved
  | "released" => return .released
  | other => throw s!"unknown operation result: {other}"

/-- The name of a result. -/
def resultName : Result → String
  | .done => "done"
  | .moved => "moved"
  | .released => "released"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String) := do
  let op ← field String j "op"
  let id := nat j "id"
  match op with
  | "submit" =>
    return .submit (← parseKind (← field String j "kind")) (← field String j "target")
      (nats j "needs")
  | "release" => return .work (.release id)
  | "claim" => return .work (.claim id (← field String j "worker") (nat j "now"))
  | "heartbeat" => return .work (.heartbeat id (nat j "claim") (nat j "now"))
  | "complete" =>
    return .work (.complete id (nat j "claim") (← parseResult (fieldOr String j "result" "done"))
      (nat j "now"))
  | "fail" => return .work (.fail id (nat j "claim") (nat j "now"))
  | "lapse" => return .work (.lapse id (nat j "now"))
  | "cascade" => return .work (.cascade id (nat j "now"))
  | "prune" => return .work (.prune id (nat j "now"))
  | "crash" => return .work (.crash (← field String j "worker"))
  | "child" => return .child id (nat j "claim")
  | "advance" => return .advance (← field String j "target")
  | "cancel" => return .cancel id (← field String j "key") (nat j "now")
  | "retry" => return .retry id (← field String j "key")
  | "work-abandon" => return .work (.abandon id (nat j "now"))
  | "work-submit" =>
    return .work (.submit id
      ⟨← parseKind (← field String j "kind"), ← field String j "target", 0⟩ (nats j "needs"))
  | other => throw s!"unknown topology-operation step: {other}"

/-- The operation state a job phase is stored as, with the phase's own
fields. -/
def phaseFields : Hub.Job.Phase String Result → List (String × Json)
  | .blocked => [("state", "pending")]
  | .pending => [("state", "pending")]
  | .claimed owner expires =>
    [("state", "running"), ("owner", owner), ("lease_expires_at", expires)]
  | .retry after => [("state", "pending"), ("retry_after", after)]
  | .succeeded result => [("state", "succeeded"), ("result", resultName result)]
  | .dead .abandoned => [("state", "cancelled")]
  | .dead _ => [("state", "failed")]

/-- An operation row as JSON. -/
def rowJson (s : State String String String)
    (j : Hub.Job.Job Nat String Result (Payload String)) : Json :=
  let described := phaseFields j.phase
  let slot (key : String) : String × Json := (key, (described.lookup key).getD Json.null)
  Json.mkObj
    [("id", j.id), ("kind", kindName j.payload.kind), ("target", j.payload.target),
     ("target_generation", j.payload.generation), ("needs", natsJson j.needs),
     slot "state", slot "owner", slot "lease_expires_at", slot "retry_after", slot "result",
     ("attempts", j.attempt), ("claims", j.claims),
     ("finished_at", optJson (fun (n : Nat) => n) j.finished),
     ("retried_by", optJson (fun (n : Nat) => n) (s.successor j.id))]

/-- The targets the steps name. -/
def targetsOf (events : List (Event String String String)) : List String :=
  (events.filterMap fun
    | .submit _ target _ => some target
    | .advance target => some target
    | _ => none).eraseDups

/-- The (operation, key) pairs the steps name. -/
def keysOf (events : List (Event String String String)) : List (Nat × String) :=
  (events.filterMap fun
    | .cancel op key _ => some (op, key)
    | .retry op key => some (op, key)
    | _ => none).eraseDups

/-- Replays operation steps from an empty table. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  let children := final.children.reverse.map fun c =>
    Json.mkObj
      [("operation_id", c.op), ("claim", c.claim), ("target", c.target),
       ("generation", c.generation)]
  let desired := (targetsOf events).map fun (target : String) =>
    Json.mkObj [("target", target), ("generation", final.desired target)]
  let mutations := (keysOf events).filterMap fun (op, key) =>
    (final.mutations (op, key)).map fun
      | .cancelled =>
        Json.mkObj
          [("operation_id", op), ("idempotency_key", key), ("outcome", "cancelled"),
           ("successor", Json.null)]
      | .retried successor =>
        Json.mkObj
          [("operation_id", op), ("idempotency_key", key), ("outcome", "retried"),
           ("successor", successor)]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("topology_operations", listJson (rowJson final) final.jobs.jobs),
     ("child_actions", Json.arr children.toArray),
     ("desired_generation", Json.arr desired.toArray),
     ("topology_operation_mutations", Json.arr mutations.toArray)]

/-- The command this module adds to `hub-model`. -/
def commands : List Reference.Command := [("topology-operation", run)]

end TopologyOperation

end Reference.Control
