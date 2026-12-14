import Hub.Runtime.Ingress
import Hub.Runtime.WorkPlan
import Reference.Runtime.KeyRotation
import Reference.Runtime.RollingDeploy
import Reference.Json
import Reference.Run

/-!
# Reference commands: runtime

Exports `ingress`, `work-plan`, `key-rotation`, and `rolling-deploy` for
Rust conformance replay against `Hub.Runtime`.
-/

open Lean

namespace Reference.Runtime

/-- A nested JSON object field, defaulting to `null`. -/
def sub (j : Json) (key : String) : Json :=
  fieldOr Json j key Json.null

/-- A list of strings field, defaulting to empty. -/
def strings (j : Json) (key : String) : List String :=
  fieldOr (List String) j key []

/-- A list of strings as a JSON array. -/
def stringsJson (values : List String) : Json :=
  listJson Json.str values

/-! ## `ingress` -/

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

/-! ## `work-plan` -/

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

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("ingress", Ingress.run), ("work-plan", WorkPlan.run)] ++
    KeyRotation.commands ++ RollingDeploy.commands

end Reference.Runtime
