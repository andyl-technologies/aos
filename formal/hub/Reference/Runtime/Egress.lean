import Hub.Runtime.EgressRules
import Reference.Runtime.EdgeCache
import Reference.Json
import Reference.Run

/-!
# Reference commands: the egress gateway

The `egress` command of the runtime area. The command table is in
`Reference.Runtime`.
-/

open Lean

namespace Reference.Runtime

/-! ## `egress`

```text
input:  {"timing": {"window": N, "skew": N}, "now": N,
         "rules": {"skewMargin": B},
         "steps": [STEP, ...]}
STEP:   {"op": "admit", "nonce": N, "expires": N, "clock": N}
      | {"op": "send", "nonce": N, "expires": N}
      | {"op": "crash"}
      | {"op": "prune", "clock": N}
      | {"op": "tick", "elapsed": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "nonces": [{"nonce": N, "expires": N}, ...],
         "ready": [{"nonce": N, "expires": N}, ...],
         "sent": [{"nonce": N, "expires": N}, ...]}
```

The egress gateway's nonce table and upstream calls, replayed by
`Egress.runUnder`. `window` and `skew` default to 60 and 5. `now` is the
slowest replica's clock at the start; every `clock` must lie within `skew`
of the current reference time, which `tick` advances. `rules.skewMargin`
defaults to true, which is the specification; false replays the weaker
design that deletes a row as soon as it is expired on the deleting replica's
own clock. `nonces` are the rows remembered at the end, `ready` the requests
admitted and not yet sent, and `sent` every upstream call, each oldest
first. Reasons are `notAdmitted` and `nonce:` followed by
`clockOutOfBounds`, `expired`, `tooFarAhead`, or `replayed`. -/

namespace Egress

open Hub.Runtime.Egress

/-- The name of a nonce table refusal. -/
def nonceRefusalName : Hub.Iam.Nonce.Refusal → String
  | .clockOutOfBounds => "clockOutOfBounds"
  | .expired => "expired"
  | .tooFarAhead => "tooFarAhead"
  | .replayed => "replayed"

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .nonce why => s!"nonce:{nonceRefusalName why}"
  | .notAdmitted => "notAdmitted"

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "admit" => return .admit (nat j "nonce") (nat j "expires") (nat j "clock")
  | "send" => return .send (nat j "nonce") (nat j "expires")
  | "crash" => return .crash
  | "prune" => return .prune (nat j "clock")
  | "tick" => return .tick (nat j "elapsed")
  | other => throw s!"unknown egress step: {other}"

/-- A request as JSON. -/
def requestJson (r : Nat × Nat) : Json :=
  Json.mkObj [("nonce", r.1), ("expires", r.2)]

/-- Replays egress gateway steps. -/
def run (j : Json) : Except String Json := do
  let t := sub j "timing"
  let tm : Timing :=
    { window := fieldOr Nat t "window" Timing.standard.window
      skew := fieldOr Nat t "skew" Timing.standard.skew }
  let rules : Rules := ⟨fieldOr Bool (sub j "rules") "skewMargin" true⟩
  let events ← (items j "steps").mapM parseStep
  let start : State := ⟨{ now := nat j "now", rows := [], accepted := [] }, [], []⟩
  let (verdicts, final) := runUnder rules tm start events
  return Json.mkObj
    [("steps", listJson (verdictJson refusalName) verdicts),
     ("nonces", listJson requestJson final.nonces.rows.reverse),
     ("ready", listJson requestJson final.ready.reverse),
     ("sent", listJson requestJson final.sent.reverse)]

end Egress

end Reference.Runtime
