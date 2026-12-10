import Hub.Runtime.Negotiation
import Reference.Coordination
import Reference.Runtime.Deployment
import Reference.Json
import Reference.Run

/-!
# Reference commands: storage work negotiation

The `work-negotiate` command of the runtime area: the readiness gate as
negotiation, the per-plan issuing decision, and the version an executor
executes a delivered plan under during a rollout. The command table is in
`Reference.Runtime`.
-/

open Lean

namespace Reference.Runtime

open Reference.Coordination (strings)

/-! ## `work-negotiate`

```text
input:  {"native": [N, ...],
         "needs": {"protocol": N, "capabilities": [CAP, ...], "consoleAsset": N | null},
         "peer": {"protocols": [N, ...], "capabilities": [CAP, ...], "consoleAsset": N | null}
                 | null,
         "operations": [S, ...],
         "rollout": {"releases": [{"release": N, "accepts": [N, ...]}, ...],
                     "steps": [STEP, ...]}}
STEP:   {"op": "join" | "leave", "release": N}
      | {"op": "issue" | "expire", "version": N}
      | {"op": "deliver", "release": N, "version": N}
OUTCOME: {"outcome": "agreed", "version": N} | {"outcome": "noCommonVersion"}
       | {"outcome": "missingCapability", "capability": CAP}
output: {"pairing": "ready" | "unreachable" | "protocol" | "capability:CAP" | "console",
         "protocol": OUTCOME | null, "console": OUTCOME | null,
         "operations": [{"name": S, ...OUTCOME} | {"name": S, "outcome": "unknownOperation"},
                        ...],
         "rollout": {"steps": [{"accepted": true}
                               | {"accepted": true, "executedUnder": N | null,
                                  "refusal": S | null}
                               | {"accepted": false, "reason": S}, ...],
                     "registered": [N, ...], "inflight": [N, ...]}}
```

`pairing` is `Startup.pair`; `protocol` and `console` are what
`Versions.negotiate` returns for the two readiness questions of
`Negotiation.pair_is_negotiation` (`console` is null when the process
renders no pages, and both are null when the peer did not answer).
`operations` are storage work operation wire names, each decided by
`Negotiation.issue` for a native Hub that can issue the versions in `native`
(default: the one in `needs`); a peer that did not answer advertises
nothing. `rollout` replays steps of
`Hub.Lifecycle.Versions`; for each accepted `deliver` it also reports the
version `Negotiation.executes` gives when the plan `Negotiation.oldPlan`,
reissued at the delivered version, reaches the executor
`Negotiation.redeployed` implementing exactly the versions the receiving
release accepts, at clock 100, and the executor's refusal if any. Rollout
reasons are those of `version-negotiate`. CAP is as for `deployment`. -/

namespace WorkNegotiate

open Hub.Runtime.Negotiation
open Hub.Runtime.Startup (Capability Needs Peer)
open Hub.Lifecycle.Versions (Outcome Releases)
open Deployment (parseCapability capabilityName pairName)

/-- A negotiation outcome as JSON fields. -/
def outcomeFields : Outcome Capability → List (String × Json)
  | .agreed version => [("outcome", "agreed"), ("version", toJson version)]
  | .noCommonVersion => [("outcome", "noCommonVersion")]
  | .missingCapability c => [("outcome", "missingCapability"), ("capability", capabilityName c)]

/-- The name of a rollout refusal. -/
def rolloutRefusalName : Hub.Lifecycle.Versions.Refusal → String
  | why => ((toString (repr why)).splitOn ".").getLastD ""

/-- One rollout step. -/
def parseStep (j : Json) : Except String Hub.Lifecycle.Versions.Event := do
  let op ← field String j "op"
  match op with
  | "join" => return .join (nat j "release")
  | "leave" => return .leave (nat j "release")
  | "issue" => return .issue (nat j "version")
  | "deliver" => return .deliver (nat j "release") (nat j "version")
  | "expire" => return .expire (nat j "version")
  | other => throw s!"unknown rollout step: {other}"

/-- What an accepted step reports beyond its acceptance: for a delivery,
the version the receiving executor executes the plan under. -/
def delivered (rel : Releases) : Hub.Lifecycle.Versions.Event → List (String × Json)
  | .deliver release version =>
    let ex := { redeployed with versions := rel.accepts release }
    let plan := { oldPlan with version := version }
    let refusal : Json :=
      match Hub.Runtime.WorkPlan.firstFailure (Hub.Runtime.WorkPlan.checks ex 100 plan) with
      | some why => ((toString (repr why)).splitOn ".").getLastD ""
      | none => Json.null
    [("executedUnder", optJson (fun n : Nat => toJson n) (executes ex 100 plan)),
     ("refusal", refusal)]
  | _ => []

/-- Replays rollout steps; a refused step changes nothing. -/
def walk (rel : Releases) :
    Hub.Lifecycle.Versions.State → List Hub.Lifecycle.Versions.Event →
      List Json × Hub.Lifecycle.Versions.State
  | s, [] => ([], s)
  | s, e :: rest =>
    match Hub.Lifecycle.Versions.check rel s e with
    | none =>
      let later := walk rel (Hub.Lifecycle.Versions.apply s e) rest
      (Json.mkObj (("accepted", Json.bool true) :: delivered rel e) :: later.1, later.2)
    | some why =>
      let later := walk rel s rest
      (Json.mkObj [("accepted", Json.bool false), ("reason", rolloutRefusalName why)] :: later.1,
        later.2)

/-- Replays a rollout. -/
def rolloutJson (j : Json) : Except String Json := do
  let table := (items j "releases").map fun e =>
    (nat e "release", fieldOr (List Nat) e "accepts" [])
  let rel : Releases := { accepts := fun n => (table.lookup n).getD [] }
  let events ← (items j "steps").mapM parseStep
  let (answers, final) := walk rel Hub.Lifecycle.Versions.State.initial events
  return Json.mkObj
    [("steps", Json.arr answers.toArray),
     ("registered", listJson (fun n : Nat => toJson n) final.registered),
     ("inflight", listJson (fun n : Nat => toJson n) final.inflight)]

/-- Decides readiness, issuing, and a rollout. -/
def run (j : Json) : Except String Json := do
  let needsJson := sub j "needs"
  let needs : Needs :=
    { protocol := fieldOr Nat needsJson "protocol" 1
      capabilities := ← (strings needsJson "capabilities").mapM parseCapability
      consoleAsset := fieldOpt Nat needsJson "consoleAsset" }
  let peerJson := sub j "peer"
  let peer : Option Peer ←
    if peerJson.isNull then pure none
    else do
      let capabilities ← (strings peerJson "capabilities").mapM parseCapability
      pure (some
        { protocols := fieldOr (List Nat) peerJson "protocols" []
          capabilities := capabilities
          consoleAsset := fieldOpt Nat peerJson "consoleAsset" })
  let native := fieldOr (List Nat) j "native" [needs.protocol]
  let protocol : Json :=
    match peer with
    | some p =>
      Json.mkObj (outcomeFields
        (Hub.Lifecycle.Versions.negotiate (startupAdvert needs) (peerAdvert p)
          (readinessOperation needs)))
    | none => Json.null
  let console : Json :=
    match peer, needs.consoleAsset with
    | some p, some _ =>
      Json.mkObj (outcomeFields
        (Hub.Lifecycle.Versions.negotiate (startupAdvert needs) (peerAdvert p) consoleOperation))
    | _, _ => Json.null
  let operation (name : String) : Json :=
    match peer, Hub.Runtime.WorkPlan.Operation.ofName name with
    | some p, some op => Json.mkObj (("name", Json.str name) :: outcomeFields (issue native p op))
    | none, some op =>
      Json.mkObj (("name", Json.str name) :: outcomeFields (issue native ⟨[], [], none⟩ op))
    | _, none => Json.mkObj [("name", name), ("outcome", "unknownOperation")]
  let rollout ←
    match j.getObjVal? "rollout" with
    | .ok r => do
      let out ← rolloutJson r
      pure [("rollout", out)]
    | .error _ => pure []
  return Json.mkObj
    ([("pairing", Json.str (pairName (Hub.Runtime.Startup.pair needs peer))),
      ("protocol", protocol), ("console", console),
      ("operations", listJson operation (strings j "operations"))] ++ rollout)

end WorkNegotiate

end Reference.Runtime
