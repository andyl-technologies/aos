import Hub.Runtime.RollingDeploy
import Reference.Json
import Reference.Run

/-!
# Reference command: `rolling-deploy`

Replays asymmetric Worker-vs-Native rolling-deploy capability probes against
`Hub.Runtime.RollingDeploy`.

```text
input:  {"nativeAsset": N,
         "workerAsset": N | null,
         "deploymentMatches": B,
         "storageProtocolMatches": B}
output: {"outcome": "ready" | "assetVersionSkew" | "storageMismatch",
         "withinAdjacentWindow": B,
         "storageWorkAllowed": B,
         "nativeStartupAllowed": B}
```
-/

open Lean

namespace Reference.Runtime.RollingDeploy

open Hub.Runtime.RollingDeploy

/-- Renders a probe outcome name. -/
def outcomeName : ProbeOutcome → String
  | .ready => "ready"
  | .assetVersionSkew _ _ => "assetVersionSkew"
  | .storageMismatch => "storageMismatch"

/-- Evaluates one hybrid rolling-deploy capability snapshot. -/
def run (j : Json) : Except String Json := do
  let state : DeployState :=
    { nativeAsset := nat j "nativeAsset"
      workerAsset := fieldOpt Nat j "workerAsset"
      deploymentMatches := flag j "deploymentMatches"
      storageProtocolMatches := flag j "storageProtocolMatches" }
  pure <| Json.mkObj
    [("outcome", outcomeName (probe state)),
     ("withinAdjacentWindow", withinAdjacentWindow state.nativeAsset state.workerAsset),
     ("storageWorkAllowed", storageWorkAllowed state),
     ("nativeStartupAllowed", nativeStartupAllowed state)]

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("rolling-deploy", run)]

end Reference.Runtime.RollingDeploy
