import Hub.Runtime.DrainRules
import Reference.Coordination
import Reference.Runtime.EdgeCache
import Reference.Json
import Reference.Run

/-!
# Reference commands: drain, repair, and the last verified copy

The `placement-drain` command of the runtime area. The command table is in
`Reference.Runtime`.
-/

open Lean

namespace Reference.Runtime

open Reference.Coordination (stringsJson strings)

/-! ## `placement-drain`

```text
input:  {"placements": [S, ...],
         "timing": {"lease": N, "maxAttempts": N, "maxClaims": N, "retention": N},
         "rules": {"freshWitness": B},
         "steps": [STEP, ...]}
STEP:   {"op": "submit",    "placement": S, "operation": N}
      | {"op": "claim",     "placement": S, "operation": N, "worker": S, "now": N}
      | {"op": "heartbeat", "placement": S, "operation": N, "claim": N, "now": N}
      | {"op": "complete",  "placement": S, "operation": N, "claim": N, "now": N}
      | {"op": "fail",      "placement": S, "operation": N, "claim": N, "now": N}
      | {"op": "lapse",     "placement": S, "operation": N, "now": N}
      | {"op": "crash",     "worker": S}
      | {"op": "setPolicy", "desired": [S, ...]}
      | {"op": "upload",  "placement": S, "key": S}
      | {"op": "admit",   "key": S, "placement": S}
      | {"op": "retire",  "key": S}
      | {"op": "copy",    "placement": S, "key": S}
      | {"op": "age",     "placement": S, "key": S}
      | {"op": "lose",    "placement": S, "key": S}
      | {"op": "observe", "placement": S, "key": S, OWNER}
      | {"op": "refute",  "placement": S, "key": S, OWNER}
      | {"op": "startDrain", "placement": S, OWNER}
      | {"op": "evict",   "placement": S, "key": S, OWNER}
      | {"op": "remove",  "placement": S, OWNER}
OWNER:  "operation": {"placement": S, "operation": N}, "claim": N
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "desired": [S, ...],
         "live": [S, ...],
         "placements": [{"placement": S, "status": S, "holds": [S, ...], "rows": [S, ...],
                         "fresh": [S, ...]}, ...],
         "operations": [{"placement": S, "operation": N, "phase": S, "owner": S | null,
                         "expires": N | null, "claims": N}, ...],
         "unprotected": [S, ...]}
```

Placement policy, controller-run drain and deletion, provider loss, and
repair (`Drain.runUnder`), starting from empty placements that are all in
service and all named by the policy. `timing` defaults to the placement
scan constants. The first seven steps act on a controller operation's job
row; OWNER names the operation a fenced step runs under and the claim
number that row was given. `holds` is what the provider physically has,
`rows` the presence rows, and `fresh` the rows verified within the
durability window. `unprotected` lists the live objects that no in-service
placement both holds and has a row for; under the specified rules it is
always empty. `rules.freshWitness` defaults to true, which is the
specification; false replays the weaker drain guard that accepts any
presence row. Reasons are those of the `job` command for operation steps,
plus `notOwner`, `notInService`, `removed`, `unknownPlacement`,
`notVerified`, `noSource`, `notPresent`, `stillPresent`, `stillDesired`,
`lastCopy`, `notDraining`, and, for a `lose` step outside the provider
assumptions, `recentlyVerified` and `onlyCopy`. -/

namespace PlacementDrain

open Hub.Runtime.Drain

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .job why => Reference.Coordination.Job.refusalName why
  | .notOwner => "notOwner"
  | .notInService => "notInService"
  | .removed => "removed"
  | .unknownPlacement => "unknownPlacement"
  | .notVerified => "notVerified"
  | .noSource => "noSource"
  | .notPresent => "notPresent"
  | .stillPresent => "stillPresent"
  | .recentlyVerified => "recentlyVerified"
  | .onlyCopy => "onlyCopy"
  | .stillDesired => "stillDesired"
  | .lastCopy => "lastCopy"
  | .notDraining => "notDraining"

/-- The name of a status. -/
def statusName : Status → String
  | .inService => "inService"
  | .draining => "draining"
  | .removed => "removed"

/-- The timing an input names, defaulting to the placement scan's. -/
def parseTiming (j : Json) : Hub.Job.Timing :=
  let t := sub j "timing"
  let base := Hub.Job.Timing.placementScan
  { base with
    lease := fieldOr Nat t "lease" base.lease
    maxAttempts := fieldOr Nat t "maxAttempts" base.maxAttempts
    maxClaims := fieldOr Nat t "maxClaims" base.maxClaims
    retention := fieldOr Nat t "retention" base.retention }

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String) := do
  let op ← field String j "op"
  let placement : Except String String := field String j "placement"
  let number := nat j "operation"
  let key : Except String String := field String j "key"
  let owner : Except String (String × Nat) := do
    let named := sub j "operation"
    pure (← field String named "placement", nat named "operation")
  let claim := nat j "claim"
  match op with
  | "submit" => return .job (.submit (← placement, number) () [])
  | "claim" =>
    return .job (.claim (← placement, number) (← field String j "worker") (nat j "now"))
  | "heartbeat" => return .job (.heartbeat (← placement, number) claim (nat j "now"))
  | "complete" => return .job (.complete (← placement, number) claim () (nat j "now"))
  | "fail" => return .job (.fail (← placement, number) claim (nat j "now"))
  | "lapse" => return .job (.lapse (← placement, number) (nat j "now"))
  | "crash" => return .job (.crash (← field String j "worker"))
  | "setPolicy" => return .setPolicy (strings j "desired")
  | "upload" => return .upload (← placement) (← key)
  | "admit" => return .admit (← key) (← placement)
  | "retire" => return .retire (← key)
  | "copy" => return .copy (← placement) (← key)
  | "age" => return .age (← placement) (← key)
  | "lose" => return .lose (← placement) (← key)
  | "observe" => return .observe (← placement) (← owner) claim (← key)
  | "refute" => return .refute (← placement) (← owner) claim (← key)
  | "startDrain" => return .startDrain (← placement) (← owner) claim
  | "evict" => return .evict (← placement) (← owner) claim (← key)
  | "remove" => return .remove (← placement) (← owner) claim
  | other => throw s!"unknown placement-drain step: {other}"

/-- A controller operation's row as JSON. -/
def operationJson (j : Hub.Job.Job (String × Nat) String Unit Unit) : Json :=
  let (phase, owner, expires) : String × Json × Json :=
    match j.phase with
    | .blocked => ("blocked", Json.null, Json.null)
    | .pending => ("pending", Json.null, Json.null)
    | .claimed owner expires => ("claimed", owner, expires)
    | .retry _ => ("retry", Json.null, Json.null)
    | .succeeded _ => ("succeeded", Json.null, Json.null)
    | .dead _ => ("dead", Json.null, Json.null)
  Json.mkObj
    [("placement", j.id.1), ("operation", j.id.2), ("phase", phase), ("owner", owner),
     ("expires", expires), ("claims", j.claims)]

/-- Replays placement policy, drain, loss, and repair steps. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let placements := strings j "placements"
  let rules : Rules := ⟨fieldOr Bool (sub j "rules") "freshWitness" true⟩
  let events ← (items j "steps").mapM parseStep
  let start : State String String String := State.initial placements
  let (verdicts, final) := runUnder rules tm start events
  let placementJson (p : String) : Json :=
    Json.mkObj
      [("placement", p), ("status", statusName (final.status p)),
       ("holds", stringsJson (final.holds p).reverse),
       ("rows", stringsJson (final.rows p).reverse),
       ("fresh", stringsJson (final.fresh p).reverse)]
  let covered (k : String) : Bool :=
    placements.any fun p =>
      decide (final.status p = .inService) && decide (k ∈ final.holds p) &&
        decide (k ∈ final.rows p)
  return Json.mkObj
    [("steps", listJson (verdictJson refusalName) verdicts),
     ("desired", stringsJson final.desired),
     ("live", stringsJson final.live.reverse),
     ("placements", listJson placementJson placements),
     ("operations", listJson operationJson final.jobs.jobs),
     ("unprotected", stringsJson (final.live.reverse.filter fun k => !covered k))]

end PlacementDrain

end Reference.Runtime
