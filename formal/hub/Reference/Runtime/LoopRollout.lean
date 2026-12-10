import Hub.Runtime.LoopRollout
import Reference.Coordination
import Reference.Runtime.EdgeCache
import Reference.Json
import Reference.Run

/-!
# Reference commands: loops across restarts and rollouts

The `loop-rollout` command of the runtime area. The command table is in
`Reference.Runtime`.
-/

open Lean

namespace Reference.Runtime

open Reference.Coordination (stringsJson)

/-! ## `loop-rollout`

```text
input:  {"timing": {"lease": N, "backoffBase": N, "backoffCap": N, "maxAttempts": N,
                    "maxClaims": N, "retention": N},
         "workers": [{"worker": S, "version": S}, ...],
         "rules": {"effectInCompletion": B},
         "steps": [STEP, ...]}
STEP:   a step of the `job` command
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "jobs": [JOB, ...],
         "log": [S, ...],
         "applied": [{"job": S, "version": S}, ...]}
```

One background loop run by workers of several binary versions, replayed by
`LoopRollout.run`. `timing` defaults to the webhook delivery constants and
JOB is as for `job`. A worker not listed runs version `unknown`. The effect
of an item under a version appends `VERSION:PAYLOAD` to the log; `log` is
the log at the end, oldest first, and `applied` the committed effects,
oldest first. `rules.effectInCompletion` defaults to true, which is the
specification; false replays the weaker loop whose body takes effect when
the item is claimed. Reasons are those of `job`, and `identityReused`. -/

namespace LoopRollout

open Hub.Runtime.LoopRollout

/-- The name of a refusal. -/
def refusalName : Hub.Runtime.Loops.Refusal → String
  | .job why => Reference.Coordination.Job.refusalName why
  | .identityReused => "identityReused"
  | .duplicateChild => "duplicateChild"

/-- Replays loop steps with workers of several versions. -/
def run (j : Json) : Except String Json := do
  let tm := Reference.Coordination.Job.parseTiming j
  let workers ← (items j "workers").mapM fun w => do
    pure (← field String w "worker", ← field String w "version")
  let deploy : Deploy String String (List String) String :=
    { binary := fun worker => (workers.lookup worker).getD "unknown"
      fallback := "unknown"
      body := fun version payload log => log ++ [s!"{version}:{payload}"] }
  let rules : Rules := ⟨fieldOr Bool (sub j "rules") "effectInCompletion" true⟩
  let events ← (items j "steps").mapM Reference.Coordination.Job.parseStep
  let start : State String String String String (List String) String := State.initial []
  let (verdicts, final) := Hub.Runtime.LoopRollout.run rules tm deploy start events
  return Json.mkObj
    [("steps", listJson (verdictJson refusalName) verdicts),
     ("jobs", listJson Reference.Coordination.Job.jobJson final.table.jobs),
     ("log", stringsJson final.domain),
     ("applied", listJson (fun (x : String × String × String) =>
        Json.mkObj [("job", x.1), ("version", x.2.1)]) final.applied.reverse)]

end LoopRollout

end Reference.Runtime
