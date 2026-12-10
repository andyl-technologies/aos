import Hub.Runtime.Restore
import Reference.Runtime.EdgeCache
import Reference.Json
import Reference.Run

/-!
# Reference commands: runtime records across a restore

The `runtime-restore` command of the runtime area. The command table is in
`Reference.Runtime`.
-/

open Lean

namespace Reference.Runtime

/-! ## `runtime-restore`

```text
input:  {"rules": {"tokenIncarnation": B, "envelopeIncarnation": B},
         "steps": [STEP, ...]}
STEP:   {"op": "capture", "deployment": N}
      | {"op": "restore", "snapshot": N}
      | {"op": "reconcile", "deployment": N}
      | {"op": "runJob", "deployment": N, "job": N}
      | {"op": "claimScan", "deployment": N, "placement": N}
      | {"op": "writeScan", "deployment": N, "placement": N, "incarnation": N, "claim": N}
      | {"op": "accept", "deployment": N, "incarnation": N, "request": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "incarnation": N,
         "granted": [{"incarnation": N, "placement": N, "claim": N}, ...],
         "written": [{"incarnation": N, "placement": N, "claim": N}, ...],
         "handled": [{"incarnation": N, "request": N}, ...],
         "executions": [N, ...], "receipts": [N, ...]}
```

Scan claims, ingress envelopes, and job executions across captures and
restores of the SQL database, replayed with `Restore.checkUnder` and
`Restore.apply`. Both rules default to true, which is the specification;
with `tokenIncarnation` false a scan write is fenced by its claim number
alone, and with `envelopeIncarnation` false an envelope is recognised by
its request identifier alone. `incarnation` is the one the authority admits
at the end. `granted`, `written`, `handled`, and `executions` are oldest
first; `executions` are the jobs whose external effect was performed and
`receipts` the jobs with a terminal receipt. Reasons are
`noSuchDeployment`, `fenced`, `reconciling`, `otherIncarnation`,
`superseded`, `envelopeIncarnation`, `replayed`, and `base:` followed by a
reason of the `restore` command. -/

namespace RuntimeRestore

open Hub.Runtime.Restore

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .base why => s!"base:{((toString (repr why)).splitOn ".").getLastD ""}"
  | .noSuchDeployment => "noSuchDeployment"
  | .fenced => "fenced"
  | .reconciling => "reconciling"
  | .otherIncarnation => "otherIncarnation"
  | .superseded => "superseded"
  | .envelopeIncarnation => "envelopeIncarnation"
  | .replayed => "replayed"

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "capture" => return .base (.capture (nat j "deployment"))
  | "restore" => return .base (.restore (nat j "snapshot"))
  | "reconcile" => return .base (.reconcile (nat j "deployment"))
  | "runJob" => return .base (.runJob (nat j "deployment") (nat j "job"))
  | "claimScan" => return .claimScan (nat j "deployment") (nat j "placement")
  | "writeScan" =>
    return .writeScan (nat j "deployment") (nat j "placement") (nat j "incarnation")
      (nat j "claim")
  | "accept" => return .accept (nat j "deployment") (nat j "incarnation") (nat j "request")
  | other => throw s!"unknown runtime-restore step: {other}"

/-- A claim token as JSON. -/
def tokenJson (t : Token) : Json :=
  Json.mkObj [("incarnation", t.1), ("placement", t.2.1), ("claim", t.2.2)]

/-- Replays runtime steps across restores. -/
def run (j : Json) : Except String Json := do
  let r := sub j "rules"
  let rules : Rules :=
    ⟨fieldOr Bool r "tokenIncarnation" true, fieldOr Bool r "envelopeIncarnation" true⟩
  let events ← (items j "steps").mapM parseStep
  let (verdicts, final) := Hub.Lifecycle.trace (checkUnder rules) apply State.initial events
  return Json.mkObj
    [("steps", listJson (verdictJson refusalName) verdicts),
     ("incarnation", final.base.authority.current),
     ("granted", listJson tokenJson final.granted.reverse),
     ("written", listJson tokenJson final.written.reverse),
     ("handled", listJson (fun (e : Nat × Nat) =>
        Json.mkObj [("incarnation", e.1), ("request", e.2)]) final.handled.reverse),
     ("executions", listJson (fun n : Nat => toJson n) final.base.executions.reverse),
     ("receipts", listJson (fun n : Nat => toJson n) final.base.authority.receipts.reverse)]

end RuntimeRestore

end Reference.Runtime
