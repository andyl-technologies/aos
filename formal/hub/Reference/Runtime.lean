import Hub.Runtime.Topology
import Hub.Runtime.Startup
import Hub.Runtime.Ingress
import Hub.Runtime.WorkPlan
import Hub.Runtime.Result
import Hub.Runtime.Loops
import Hub.Runtime.Placement
import Reference.Coordination
import Reference.Runtime.EdgeCache
import Reference.Json
import Reference.Run

/-!
# Reference commands: runtime

`deployment`, `ingress`, `work-plan`, `work-result`, `queue-job`,
`placement-scan`, and `edge-cache`: the deployment admissibility rule and
the protocols between the Hub's components. Each command parses its input,
calls the definitions of `Hub.Runtime`, and prints what they return. A
command that replays steps prints, for every step, whether the model
accepted it and the reason if not; a refused step changes nothing and the
replay continues.

The `edge-cache` command and the helpers shared by all seven are in
`Reference.Runtime.EdgeCache`.

Identifiers (authorities, paths, keys, placements, workers, edges) are
strings. Every clock reading is the reading of the actor taking the step
and is given in the step.
-/

open Lean

namespace Reference.Runtime

open Reference.Coordination (strings stringsJson)

/-! ## `deployment`

```text
input:  {"build": "specified" | "reported",
         "overrides": [{"database": DB, "mechanism": MECH, "strength": STRENGTH}, ...],
         "mode": MODE, "database": DB, "localFiles": B,
         "needs": {"protocol": N, "capabilities": [CAP, ...], "consoleAsset": N | null},
         "peer": {"protocols": [N, ...], "capabilities": [CAP, ...], "consoleAsset": N | null}
                 | null}
MODE:     "native" | "replicated" | "workerOnly" | "hybrid"
DB:       "sqlite" | "postgres" | "mysql" | "durableObject"
STRENGTH: "fenced" | "admissionOnly" | "processLocal" | "missing"
CAP:      "storageWork" | "metadataBatch" | "gcIncarnation"
output: {"admissible": B, "shape": [S, ...], "offenders": [MECH, ...],
         "mechanisms": [{"mechanism": MECH, "role": "exclusion" | "optimization",
                         "inPlay": B, "strength": STRENGTH}, ...],
         "pairing": "ready" | "unreachable" | "protocol" | "capability:CAP" | "console"
                    | "notRequired"}
```

`build` defaults to `specified`; each override replaces the strength of one
mechanism on one database. `admissible` is `Topology.admissible`, `shape`
and `offenders` are why not. `pairing` is `Startup.pair` on `needs` and
`peer` in hybrid mode and `notRequired` otherwise. MECH is one of
`publishLease`, `controllerLease`, `scanClaim`, `jobClaim`, `queueExecution`,
`keyGuard`, `ingressNonce`, `egressNonce`, `localDeleteLock`,
`snapshotMutex`, `rateLimiter`, `packValidationGate`, `reaperCursor`,
`inventoryContinuation`. -/

namespace Deployment

open Hub.Runtime.Topology
open Hub.Runtime.Startup (Capability Needs Peer PairRefusal)

/-- The name of a mechanism. -/
def mechanismName : Mechanism → String
  | .publishLease => "publishLease"
  | .controllerLease => "controllerLease"
  | .scanClaim => "scanClaim"
  | .jobClaim => "jobClaim"
  | .queueExecution => "queueExecution"
  | .keyGuard => "keyGuard"
  | .ingressNonce => "ingressNonce"
  | .egressNonce => "egressNonce"
  | .localDeleteLock => "localDeleteLock"
  | .snapshotMutex => "snapshotMutex"
  | .rateLimiter => "rateLimiter"
  | .packValidationGate => "packValidationGate"
  | .reaperCursor => "reaperCursor"
  | .inventoryContinuation => "inventoryContinuation"

/-- The name of a strength. -/
def strengthName : Strength → String
  | .fenced => "fenced"
  | .admissionOnly => "admissionOnly"
  | .processLocal => "processLocal"
  | .missing => "missing"

/-- The name of a shape problem. -/
def shapeName : ShapeProblem → String
  | .unsupportedDatabase => "unsupportedDatabase"
  | .sharedLocalFiles => "sharedLocalFiles"

/-- A mode by name. -/
def parseMode : String → Except String Mode
  | "native" => .ok .native
  | "replicated" => .ok .replicated
  | "workerOnly" => .ok .workerOnly
  | "hybrid" => .ok .hybrid
  | other => .error s!"unknown mode: {other}"

/-- A database by name. -/
def parseDatabase : String → Except String Database
  | "sqlite" => .ok .sqlite
  | "postgres" => .ok .postgres
  | "mysql" => .ok .mysql
  | "durableObject" => .ok .durableObject
  | other => .error s!"unknown database: {other}"

/-- A strength by name. -/
def parseStrength (name : String) : Except String Strength :=
  match [Strength.fenced, .admissionOnly, .processLocal, .missing].find?
      (fun s => strengthName s == name) with
  | some s => .ok s
  | none => .error s!"unknown strength: {name}"

/-- A mechanism by name. -/
def parseMechanism (name : String) : Except String Mechanism :=
  match Mechanism.all.find? (fun m => mechanismName m == name) with
  | some m => .ok m
  | none => .error s!"unknown mechanism: {name}"

/-- A capability by name. -/
def parseCapability : String → Except String Capability
  | "storageWork" => .ok .storageWork
  | "metadataBatch" => .ok .metadataBatch
  | "gcIncarnation" => .ok .gcIncarnation
  | other => .error s!"unknown capability: {other}"

/-- The name of a capability. -/
def capabilityName : Capability → String
  | .storageWork => "storageWork"
  | .metadataBatch => "metadataBatch"
  | .gcIncarnation => "gcIncarnation"

/-- The name of a pairing verdict. -/
def pairName : Option PairRefusal → String
  | none => "ready"
  | some .unreachable => "unreachable"
  | some .protocol => "protocol"
  | some (.capability c) => s!"capability:{capabilityName c}"
  | some .console => "console"

/-- The build an input names, with its overrides applied. -/
def parseBuild (j : Json) : Except String Build := do
  let base ← match fieldOr String j "build" "specified" with
    | "specified" => pure Build.specified
    | "reported" => pure Build.reported
    | other => throw s!"unknown build: {other}"
  let overrides ← (items j "overrides").mapM fun o => do
    let database ← parseDatabase (← field String o "database")
    let mechanism ← parseMechanism (← field String o "mechanism")
    let strength ← parseStrength (← field String o "strength")
    pure (database, mechanism, strength)
  return fun database m =>
    match overrides.find? (fun o => o.1 == database && o.2.1 == m) with
    | some o => o.2.2
    | none => base database m

/-- Evaluates the admissibility rule and the pairing check. -/
def run (j : Json) : Except String Json := do
  let build ← parseBuild j
  let d : Hub.Runtime.Topology.Deployment :=
    { mode := ← parseMode (← field String j "mode")
      database := ← parseDatabase (← field String j "database")
      localFiles := flag j "localFiles" }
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
  let pairing :=
    if d.mode = .hybrid then pairName (Hub.Runtime.Startup.pair needs peer) else "notRequired"
  let row (m : Mechanism) : Json :=
    Json.mkObj
      [("mechanism", mechanismName m),
       ("role", if m.role = .exclusion then "exclusion" else "optimization"),
       ("inPlay", Json.bool (inPlay d m)),
       ("strength", strengthName (build d.database m))]
  return Json.mkObj
    [("admissible", Json.bool (admissible build d)),
     ("shape", stringsJson ((shapeProblems d).map shapeName)),
     ("offenders", stringsJson ((offenders build d).map mechanismName)),
     ("mechanisms", listJson row Mechanism.all),
     ("pairing", pairing)]

end Deployment

/-! ## `ingress`

```text
input:  {"config": {"trusted": [S, ...], "deployment": S, "lifetime": N, "skew": N},
         "now": N,
         "steps": [STEP, ...]}
STEP:   {"op": "arrive", "clock": N, "request": REQUEST}
      | {"op": "forward", "clock": N, "edge": {"key": S, "deployment": S}, "now": N,
         "requestId": N, "public": PUBLIC}
      | {"op": "prune", "clock": N}
      | {"op": "tick", "elapsed": N}
REQUEST: {"method": METHOD, "path": S, "body": S, "claims": [S, ...],
          "envelope": ENVELOPE | null}
ENVELOPE: {"signer": S, "deployment": S, "authority": S, "method": METHOD, "path": S,
           "body": S, "client": S, "requestId": N, "issued": N, "expires": N}
PUBLIC:  {"authority": S, "method": METHOD, "path": S, "body": S, "client": S,
          "claims": [S, ...], "smuggled": ENVELOPE | null}
METHOD:  "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" | "PATCH" | "DELETE"
output: {"steps": [{"accepted": true, "context": {"authority": S, "client": S,
                    "requestId": N} | null}
                   | {"accepted": false, "reason": S}, ...],
         "nonces": [{"nonce": N, "expires": N}, ...],
         "handled": [N, ...]}
```

`lifetime` and `skew` default to 30 and 5. `now` is the slowest replica's
clock at the start; every `clock` must lie within `skew` of the current
reference time, which `tick` advances. `arrive` presents a request to an
origin replica reading `clock`. `forward` first applies the edge
(`Ingress.forward`) to a public request at the edge's reading `now`, then
presents the result to the origin. `context` is what the origin's
host-bound logic runs with. `handled` lists the request identifiers of the
mutating envelopes accepted, oldest first. Reasons are `missing`,
`untrusted`, `wrongDeployment`, `otherRequest`, `expired`, `notYetValid`,
`tooLong`, `replayed`, and `clockOutOfBounds`. -/

namespace Ingress

open Hub.Runtime.Ingress

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .missing => "missing"
  | .untrusted => "untrusted"
  | .wrongDeployment => "wrongDeployment"
  | .otherRequest => "otherRequest"
  | .expired => "expired"
  | .notYetValid => "notYetValid"
  | .tooLong => "tooLong"
  | .replayed => "replayed"
  | .clockOutOfBounds => "clockOutOfBounds"

/-- A method by name. -/
def parseMethod : String → Except String Method
  | "GET" => .ok .get
  | "HEAD" => .ok .head
  | "OPTIONS" => .ok .options
  | "POST" => .ok .post
  | "PUT" => .ok .put
  | "PATCH" => .ok .patch
  | "DELETE" => .ok .delete
  | other => .error s!"unknown method: {other}"

/-- An envelope, or `null`. -/
def parseEnvelope (j : Json) : Except String (Option (Envelope String)) := do
  if j.isNull then return none
  return some
    { signer := ← field String j "signer"
      deployment := ← field String j "deployment"
      target :=
        { authority := ← field String j "authority"
          method := ← parseMethod (← field String j "method")
          path := ← field String j "path"
          body := fieldOr String j "body" "" }
      client := fieldOr String j "client" ""
      requestId := nat j "requestId"
      issued := nat j "issued"
      expires := nat j "expires" }

/-- One step of the input. -/
def parseStep (tm : Timing) (j : Json) : Except String (Event String) := do
  let op ← field String j "op"
  match op with
  | "arrive" =>
    let r := sub j "request"
    return .arrive (nat j "clock")
      { method := ← parseMethod (← field String r "method")
        path := ← field String r "path"
        body := fieldOr String r "body" ""
        envelope := ← parseEnvelope (sub r "envelope")
        claims := strings r "claims" }
  | "forward" =>
    let p := sub j "public"
    let edge := sub j "edge"
    let request : Public String :=
      { authority := ← field String p "authority"
        method := ← parseMethod (← field String p "method")
        path := ← field String p "path"
        body := fieldOr String p "body" ""
        client := fieldOr String p "client" ""
        claims := strings p "claims"
        smuggled := ← parseEnvelope (sub p "smuggled") }
    return .arrive (nat j "clock")
      (forward ⟨← field String edge "key", ← field String edge "deployment"⟩ tm (nat j "now")
        (nat j "requestId") request)
  | "prune" => return .prune (nat j "clock")
  | "tick" => return .tick (nat j "elapsed")
  | other => throw s!"unknown ingress step: {other}"

/-- The context an accepted arrival establishes. -/
def contextOf : Event String → Json
  | .arrive _ a =>
    optJson (fun e : Envelope String =>
      let c := context e
      Json.mkObj [("authority", c.authority), ("client", c.client), ("requestId", c.requestId)])
      a.envelope
  | _ => Json.null

/-- Replays ingress steps. -/
def run (j : Json) : Except String Json := do
  let c := sub j "config"
  let tm : Timing := { lifetime := fieldOr Nat c "lifetime" 30, skew := fieldOr Nat c "skew" 5 }
  let cfg : Config String :=
    { trusted := strings c "trusted", deployment := ← field String c "deployment", timing := tm }
  let events ← (items j "steps").mapM (parseStep tm)
  let start : State String := ⟨{ now := nat j "now", rows := [], accepted := [] }, []⟩
  let (verdicts, final) := Hub.Runtime.Ingress.run cfg start events
  let stepJson (pair : Option Refusal × Event String) : Json :=
    match pair.1 with
    | none => Json.mkObj [("accepted", Json.bool true), ("context", contextOf pair.2)]
    | some why => Json.mkObj [("accepted", Json.bool false), ("reason", refusalName why)]
  return Json.mkObj
    [("steps", listJson stepJson (verdicts.zip events)),
     ("nonces", listJson (fun (row : Nat × Nat) =>
        Json.mkObj [("nonce", row.1), ("expires", row.2)]) final.nonces.rows.reverse),
     ("handled", listJson (fun (e : Envelope String) => (e.requestId : Json))
        final.handled.reverse)]

end Ingress

/-! ## `work-plan`

```text
input:  {"executor": {"audience": S, "deployment": S, "issuers": [S, ...],
                      "versions": [N, ...], "parsers": [N, ...],
                      "snapshots": [{"binding": S, "bindingVersion": N, "revision": N,
                                     "root": [S, ...], "credentials": [CREDENTIAL, ...],
                                     "withdrawn": B}, ...],
                      "maxLifetime": N, "skew": N},
         "clock": N,
         "plan": {"version": N, "planId": N, "operationId": N, "signer": S, "audience": S,
                  "deployment": S, "issued": N, "expires": N, "placement": S,
                  "placementVersion": N, "binding": S, "bindingVersion": N, "snapshot": N,
                  "credentials": [CREDENTIAL, ...], "root": [S, ...], "operation": S,
                  "selector": [S, ...], "parser": N, "cursor": N,
                  "limits": {"objects": N, "sourceBytes": N, "resultBytes": N},
                  "review": {"upload": N, "etag": N, "size": N, "claim": N} | null},
         "produced": N,
         "retry": {"transient": B, "attempt": N}}
CREDENTIAL: {"purpose": "read" | "write" | "delete", "reference": S, "generation": N}
output: {"accepted": true,
         "access": {"placement": S, "binding": S, "snapshot": N, "key": [S, ...],
                    "credentials": [CREDENTIAL, ...]},
         "mutates": B, "resultCap": N,
         "reply": {"bytes": N} | "tooLarge" | null,
         "mayRetry": B | null}
      | {"accepted": false, "reason": S}
```

The executor's decision on one plan at its own clock reading
(`WorkPlan.validateNamed`). `operation` is a wire name such as `head` or
`delete_if_matches`. Each selector string is one path segment as it
arrives; `Segment.ofWire` classifies it. `maxLifetime` and `skew` default
to 30 and 5. With `produced`, `reply` is what the executor returns when the
operation's projection is that many bytes. With `retry`, `mayRetry` says
whether native may send the plan again after that attempt. Reasons are
`unsupportedOperation`, `unauthenticated`, `unsupportedVersion`,
`wrongAudience`, `expired`, `notYetValid`, `tooLong`, `unknownSnapshot`,
`prefixMismatch`, `unknownCredential`, `badSelector`, `unsupportedParser`,
`limitTooHigh`, and `missingReview`. -/

namespace WorkPlan

open Hub.Runtime.WorkPlan

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .unsupportedOperation => "unsupportedOperation"
  | .unauthenticated => "unauthenticated"
  | .unsupportedVersion => "unsupportedVersion"
  | .wrongAudience => "wrongAudience"
  | .expired => "expired"
  | .notYetValid => "notYetValid"
  | .tooLong => "tooLong"
  | .unknownSnapshot => "unknownSnapshot"
  | .prefixMismatch => "prefixMismatch"
  | .unknownCredential => "unknownCredential"
  | .badSelector => "badSelector"
  | .unsupportedParser => "unsupportedParser"
  | .limitTooHigh => "limitTooHigh"
  | .missingReview => "missingReview"

/-- A purpose by name. -/
def parsePurpose : String → Except String Purpose
  | "read" => .ok .read
  | "write" => .ok .write
  | "delete" => .ok .delete
  | other => .error s!"unknown purpose: {other}"

/-- The name of a purpose. -/
def purposeName : Purpose → String
  | .read => "read"
  | .write => "write"
  | .delete => "delete"

/-- A credential reference. -/
def parseCredential (j : Json) : Except String (Credential String) := do
  return ⟨← parsePurpose (← field String j "purpose"), ← field String j "reference",
    nat j "generation"⟩

/-- A credential reference as JSON. -/
def credentialJson (c : Credential String) : Json :=
  Json.mkObj [("purpose", purposeName c.purpose), ("reference", c.reference),
    ("generation", c.generation)]

/-- The executor an input describes. -/
def parseExecutor (j : Json) : Except String (Executor String) := do
  let snapshots ← (items j "snapshots").mapM fun sn => do
    let credentials ← (items sn "credentials").mapM parseCredential
    pure
      ({ binding := ← field String sn "binding", bindingVersion := nat sn "bindingVersion"
         revision := nat sn "revision", root := strings sn "root", credentials := credentials
         withdrawn := flag sn "withdrawn" } : Snapshot String)
  let audience ← field String j "audience"
  let deployment ← field String j "deployment"
  return {
      audience := audience, deployment := deployment
      issuers := strings j "issuers", versions := fieldOr (List Nat) j "versions" [1]
      parsers := fieldOr (List Nat) j "parsers" [1], snapshots := snapshots
      policy :=
        { Policy.standard with
          maxLifetime := fieldOr Nat j "maxLifetime" Policy.standard.maxLifetime
          skew := fieldOr Nat j "skew" Policy.standard.skew } }

/-- The plan an input describes, for a given operation. -/
def parsePlan (j : Json) : Except String (Operation → Plan String) := do
  let credentials ← (items j "credentials").mapM parseCredential
  let limits := sub j "limits"
  let reviewJson := sub j "review"
  let review : Option Review :=
    if reviewJson.isNull then none
    else some ⟨⟨nat reviewJson "upload", nat reviewJson "etag"⟩, nat reviewJson "size",
      nat reviewJson "claim"⟩
  let signer ← field String j "signer"
  let audience ← field String j "audience"
  let deployment ← field String j "deployment"
  let placement ← field String j "placement"
  let binding ← field String j "binding"
  return fun operation =>
    { version := fieldOr Nat j "version" 1, planId := nat j "planId"
      operationId := nat j "operationId", signer := signer, audience := audience
      deployment := deployment, issued := nat j "issued", expires := nat j "expires"
      placement := placement, placementVersion := nat j "placementVersion"
      binding := binding, bindingVersion := nat j "bindingVersion", snapshot := nat j "snapshot"
      credentials := credentials, root := strings j "root", operation := operation
      selector := (strings j "selector").map Segment.ofWire
      parser := fieldOr Nat j "parser" 1, cursor := nat j "cursor"
      limits := ⟨nat limits "objects", nat limits "sourceBytes", nat limits "resultBytes"⟩
      review := review }

/-- Validates one plan. -/
def run (j : Json) : Except String Json := do
  let ex ← parseExecutor (sub j "executor")
  let planJson := sub j "plan"
  let plan ← parsePlan planJson
  let name ← field String planJson "operation"
  match validateNamed ex (nat j "clock") name plan with
  | .error why =>
    return Json.mkObj [("accepted", Json.bool false), ("reason", refusalName why)]
  | .ok acc =>
    let operation := (Operation.ofName name).getD .head
    let replyJson : Json :=
      match fieldOpt Nat j "produced" with
      | none => Json.null
      | some produced =>
        match reply (plan operation) produced with
        | .result bytes => Json.mkObj [("bytes", bytes)]
        | .tooLarge => "tooLarge"
    let retry := sub j "retry"
    let retryJson : Json :=
      if retry.isNull then Json.null
      else Json.bool (mayRetry ex.policy operation (flag retry "transient") (nat retry "attempt"))
    return Json.mkObj
      [("accepted", Json.bool true),
       ("access", Json.mkObj
          [("placement", acc.placement), ("binding", acc.binding), ("snapshot", acc.snapshot),
           ("key", stringsJson acc.key),
           ("credentials", listJson credentialJson acc.credentials)]),
       ("mutates", Json.bool operation.mutates),
       ("resultCap", operation.resultCap),
       ("reply", replyJson),
       ("mayRetry", retryJson)]

end WorkPlan

/-! ## `work-result`

```text
input:  {"config": {"lifetime": N, "cap": N},
         "targets": [S, ...],
         "fence": FENCE,
         "steps": [STEP, ...]}
FENCE:  {"placement": S, "placementVersion": N, "binding": S, "bindingVersion": N,
         "snapshot": N, "authority": N, "job": N}
STEP:   {"op": "issue", "clock": N}
      | {"op": "change", "part": "placement" | "binding" | "snapshot" | "authority" | "job"}
      | {"op": "deliver", "clock": N,
         "result": {"planId": N, "placement": S, "placementVersion": N, "binding": S,
                    "bindingVersion": N, "snapshot": N, "start": N,
                    "items": [{"key": S, "value": S}, ...], "next": N, "bytes": N}}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "current": FENCE,
         "issued": {"planId": N, "cursor": N, "expires": N, "fence": FENCE} | null,
         "cursor": N, "observed": [{"key": S, "value": S}, ...], "complete": B,
         "commits": [N, ...]}
```

Native's acceptance of results for one piece of storage work
(`Result.run`). `lifetime` and `cap` default to 30 and 262144. `commits`
lists the plans whose result was committed, oldest first. Reasons are
`alreadyComplete`, `noPlan`, `otherPlan`, `substituted`, `stale`, `expired`,
`wrongStart`, `badCursor`, `wrongItems`, and `tooLarge`. -/

namespace WorkResult

open Hub.Runtime.Result

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .alreadyComplete => "alreadyComplete"
  | .noPlan => "noPlan"
  | .otherPlan => "otherPlan"
  | .substituted => "substituted"
  | .stale => "stale"
  | .expired => "expired"
  | .wrongStart => "wrongStart"
  | .badCursor => "badCursor"
  | .wrongItems => "wrongItems"
  | .tooLarge => "tooLarge"

/-- A fence. -/
def parseFence (j : Json) : Except String (Fence String) := do
  return ⟨← field String j "placement", nat j "placementVersion", ← field String j "binding",
    nat j "bindingVersion", nat j "snapshot", nat j "authority", nat j "job"⟩

/-- A fence as JSON. -/
def fenceJson (f : Fence String) : Json :=
  Json.mkObj
    [("placement", f.placement), ("placementVersion", f.placementVersion),
     ("binding", f.binding), ("bindingVersion", f.bindingVersion), ("snapshot", f.snapshot),
     ("authority", f.authority), ("job", f.job)]

/-- A fence component by name. -/
def parsePart : String → Except String Part
  | "placement" => .ok .placement
  | "binding" => .ok .binding
  | "snapshot" => .ok .snapshot
  | "authority" => .ok .authority
  | "job" => .ok .job
  | other => .error s!"unknown fence part: {other}"

/-- An observation as JSON. -/
def itemJson (item : String × String) : Json :=
  Json.mkObj [("key", item.1), ("value", item.2)]

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String) := do
  let op ← field String j "op"
  match op with
  | "issue" => return .issue (nat j "clock")
  | "change" => return .change (← parsePart (← field String j "part"))
  | "deliver" =>
    let r := sub j "result"
    let observations ← (items r "items").mapM fun item => do
      pure (← field String item "key", fieldOr String item "value" "")
    return .deliver (nat j "clock")
      { planId := nat r "planId", placement := ← field String r "placement"
        placementVersion := nat r "placementVersion", binding := ← field String r "binding"
        bindingVersion := nat r "bindingVersion", snapshot := nat r "snapshot"
        start := nat r "start", items := observations, next := nat r "next"
        bytes := nat r "bytes" }
  | other => throw s!"unknown work-result step: {other}"

/-- Replays native's acceptance of results. -/
def run (j : Json) : Except String Json := do
  let c := sub j "config"
  let cfg : Config :=
    { lifetime := fieldOr Nat c "lifetime" Config.standard.lifetime
      cap := fieldOr Nat c "cap" Config.standard.cap }
  let fence ← parseFence (sub j "fence")
  let events ← (items j "steps").mapM parseStep
  let start : State String String String := State.initial (strings j "targets") fence
  let (verdicts, final) := Hub.Runtime.Result.run cfg start events
  return Json.mkObj
    [("steps", listJson (verdictJson refusalName) verdicts),
     ("current", fenceJson final.current),
     ("issued", optJson (fun (i : Issued String) =>
        Json.mkObj [("planId", i.planId), ("cursor", i.cursor), ("expires", i.expires),
          ("fence", fenceJson i.fence)]) final.issued),
     ("cursor", final.cursor),
     ("observed", listJson itemJson final.observed),
     ("complete", Json.bool final.complete),
     ("commits", listJson (fun (n : Nat) => (n : Json)) final.commits.reverse)]

end WorkResult

/-! ## `queue-job`

```text
input:  {"timing": {"lease": N, "backoffBase": N, "backoffCap": N, "maxAttempts": N,
                    "maxClaims": N, "retention": N},
         "steps": [STEP, ...]}
STEP:   any step of the `job` command
      | {"op": "deliver", "id": S, "worker": S, "now": N}
      | {"op": "finish", "id": S, "claim": N, "result": S, "now": N,
         "children": [{"id": S, "payload": S}, ...]}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "jobs": [JOB, ...],
         "domain": [S, ...], "applied": [S, ...], "issued": [S, ...]}
```

Queue executions and loop items over the job table (`Loops.run`). `timing`
defaults field by field to the queue consumer's constants: a 900 second
claim and 14 days of retention. `deliver` is a queue delivery: the consumer
claims the row the message names, exactly as `claim` does. `finish` is the
consumer's completing transaction with its follow-up rows. The effect of a
job is to append its payload to `domain`, so `domain` shows the order in
which effects were committed. `applied` lists the identities whose effect
was committed, oldest first; `issued` every identity ever submitted. JOB is
as in the `job` command. Reasons are those of the `job` command, plus
`identityReused` and `duplicateChild`. -/

namespace QueueJob

open Hub.Runtime.Loops

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .job why => Reference.Coordination.Job.refusalName why
  | .identityReused => "identityReused"
  | .duplicateChild => "duplicateChild"

/-- The timing an input names, defaulting to the queue consumer's. -/
def parseTiming (j : Json) : Hub.Job.Timing :=
  let t := sub j "timing"
  let base := QueueTiming.standard.job
  { lease := fieldOr Nat t "lease" base.lease
    backoffBase := fieldOr Nat t "backoffBase" base.backoffBase
    backoffCap := fieldOr Nat t "backoffCap" base.backoffCap
    maxAttempts := fieldOr Nat t "maxAttempts" base.maxAttempts
    maxClaims := fieldOr Nat t "maxClaims" base.maxClaims
    retention := fieldOr Nat t "retention" base.retention }

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String String) := do
  let op ← field String j "op"
  match op with
  | "deliver" =>
    return .job (.claim (← field String j "id") (← field String j "worker") (nat j "now"))
  | "finish" =>
    let children ← (items j "children").mapM fun child => do
      pure (← field String child "id", fieldOr String child "payload" "")
    return .finish (← field String j "id") (nat j "claim") (fieldOr String j "result" "")
      (nat j "now") children
  | _ => return .job (← Reference.Coordination.Job.parseStep j)

/-- A job's effect: append its payload to the log. -/
def body (payload : String) (log : List String) : List String :=
  log ++ [payload]

/-- Replays queue and loop steps from an empty table. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let events ← (items j "steps").mapM parseStep
  let start : State String String String String (List String) := State.initial []
  let (verdicts, final) := Hub.Runtime.Loops.run tm body start events
  return Json.mkObj
    [("steps", listJson (verdictJson refusalName) verdicts),
     ("jobs", listJson Reference.Coordination.Job.jobJson final.table.jobs),
     ("domain", stringsJson final.domain),
     ("applied", stringsJson (final.applied.reverse.map Prod.fst)),
     ("issued", stringsJson final.issued.reverse)]

end QueueJob

/-! ## `placement-scan`

```text
input:  {"placements": [S, ...],
         "timing": {"lease": N, "maxAttempts": N, "maxClaims": N, "retention": N},
         "steps": [STEP, ...]}
STEP:   {"op": "submit",    "placement": S, "operation": N}
      | {"op": "claim",     "placement": S, "operation": N, "worker": S, "now": N}
      | {"op": "heartbeat", "placement": S, "operation": N, "claim": N, "now": N}
      | {"op": "complete",  "placement": S, "operation": N, "claim": N, "now": N}
      | {"op": "fail",      "placement": S, "operation": N, "claim": N, "now": N}
      | {"op": "lapse",     "placement": S, "operation": N, "now": N}
      | {"op": "crash",     "worker": S}
      | {"op": "upload",  "placement": S, "key": S, "digest": N, "size": N}
      | {"op": "admit",   "key": S, "digest": N, "size": N}
      | {"op": "retire",  "key": S}
      | {"op": "copy",    "placement": S, "key": S, "digest": N, "size": N}
      | {"op": "observe", "placement": S, "operation": N, "claim": N, "key": S,
         "digest": N, "size": N}
      | {"op": "refute",  "placement": S, "operation": N, "claim": N, "key": S}
      | {"op": "markComplete", "placement": S, "operation": N, "claim": N}
      | {"op": "startDrain", "placement": S}
      | {"op": "evict",   "placement": S, "key": S}
      | {"op": "remove",  "placement": S}
OBJECT: {"key": S, "digest": N, "size": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "live": [OBJECT, ...],
         "placements": [{"placement": S, "status": S, "evidence": [OBJECT, ...],
                         "store": [OBJECT, ...]}, ...],
         "scans": [{"placement": S, "operation": N, "phase": S, "owner": S | null,
                    "expires": N | null, "claims": N}, ...]}
```

Placement scan, replication, repair, and drain (`Placement.run`), starting
from empty placements that are all syncing. `timing` defaults to the
placement scan constants (a 600 second claim). The first seven steps act on
a scan operation's job row; `claim` in the later steps is the claim number
that row was given. `store` lists what the provider holds under every key
named in the input. Reasons are those of the `job` command for scan steps,
plus `notInService`, `keyKnown`, `notStored`, `completePlacementLacks`,
`unknownObject`, `notOwner`, `notPresent`, `notSyncing`, `missingEvidence`,
`notDraining`, and `lastCopy`. -/

namespace PlacementScan

open Hub.Runtime.Placement
open Hub.Store (Body)

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .scan why => Reference.Coordination.Job.refusalName why
  | .notInService => "notInService"
  | .keyKnown => "keyKnown"
  | .notStored => "notStored"
  | .completePlacementLacks => "completePlacementLacks"
  | .unknownObject => "unknownObject"
  | .notOwner => "notOwner"
  | .notPresent => "notPresent"
  | .notSyncing => "notSyncing"
  | .missingEvidence => "missingEvidence"
  | .notDraining => "notDraining"
  | .lastCopy => "lastCopy"

/-- The name of a status. -/
def statusName : Status → String
  | .syncing => "syncing"
  | .complete => "complete"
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
  let operation := nat j "operation"
  let key : Except String String := field String j "key"
  let body : Body := ⟨nat j "digest", nat j "size"⟩
  match op with
  | "submit" => return .scan (.submit (← placement, operation) () [])
  | "claim" =>
    return .scan (.claim (← placement, operation) (← field String j "worker") (nat j "now"))
  | "heartbeat" => return .scan (.heartbeat (← placement, operation) (nat j "claim") (nat j "now"))
  | "complete" =>
    return .scan (.complete (← placement, operation) (nat j "claim") () (nat j "now"))
  | "fail" => return .scan (.fail (← placement, operation) (nat j "claim") (nat j "now"))
  | "lapse" => return .scan (.lapse (← placement, operation) (nat j "now"))
  | "crash" => return .scan (.crash (← field String j "worker"))
  | "upload" => return .upload (← placement) (← key) body
  | "admit" => return .admit (← key) body
  | "retire" => return .retire (← key)
  | "copy" => return .copy (← placement) (← key) body
  | "observe" => return .observe (← placement) operation (nat j "claim") (← key) body
  | "refute" => return .refute (← placement) operation (nat j "claim") (← key)
  | "markComplete" => return .markComplete (← placement) operation (nat j "claim")
  | "startDrain" => return .startDrain (← placement)
  | "evict" => return .evict (← placement) (← key)
  | "remove" => return .remove (← placement)
  | other => throw s!"unknown placement-scan step: {other}"

/-- An object as JSON. -/
def objectJson (x : String × Body) : Json :=
  Json.mkObj [("key", x.1), ("digest", x.2.digest), ("size", x.2.size)]

/-- A scan operation's row as JSON. -/
def scanJson (j : Hub.Job.Job (String × Nat) String Unit Unit) : Json :=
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

/-- Replays placement steps. -/
def run (j : Json) : Except String Json := do
  let tm := parseTiming j
  let placements := strings j "placements"
  let steps := items j "steps"
  let events ← steps.mapM parseStep
  let keys := (steps.filterMap fun step => fieldOpt String step "key").eraseDups
  let start : State String String String := State.initial placements
  let (verdicts, final) := Hub.Runtime.Placement.run tm start events
  let placementJson (p : String) : Json :=
    Json.mkObj
      [("placement", p), ("status", statusName (final.status p)),
       ("evidence", listJson objectJson (final.evidence p).reverse),
       ("store", listJson objectJson
          (keys.filterMap fun k => (final.store p k).map fun b => (k, b)))]
  return Json.mkObj
    [("steps", listJson (verdictJson refusalName) verdicts),
     ("live", listJson objectJson final.live.reverse),
     ("placements", listJson placementJson placements),
     ("scans", listJson scanJson final.scans.jobs)]

end PlacementScan

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("deployment", Deployment.run), ("ingress", Ingress.run), ("work-plan", WorkPlan.run),
   ("work-result", WorkResult.run), ("queue-job", QueueJob.run),
   ("placement-scan", PlacementScan.run), ("edge-cache", EdgeCache.run)]

end Reference.Runtime
