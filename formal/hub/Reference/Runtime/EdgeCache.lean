import Hub.Runtime.EdgeCache
import Reference.Coordination
import Reference.Json
import Reference.Run

/-!
# Reference commands: the edge cache

The `edge-cache` command of the runtime area, and the two helpers every
runtime command uses to print a verdict and to read a nested object. The
command table is in `Reference.Runtime`.
-/

open Lean

namespace Reference.Runtime

open Reference.Coordination (strings)

/-- A step's verdict: accepted, or refused with the model's reason. -/
def verdictJson {ε : Type} (name : ε → String) : Option ε → Json
  | none => Json.mkObj [("accepted", Json.bool true)]
  | some why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (name why))]

/-- A JSON-valued field; absent means `null`. -/
def sub (j : Json) (key : String) : Json :=
  fieldOr Json j key Json.null

/-! ## `edge-cache`

```text
input:  {"edges": [S, ...], "cap": N, "steps": [STEP, ...]}
STEP:   {"op": "announce"}
      | {"op": "adopt", "edge": S}
      | {"op": "change", "resource": RESOURCE,
         "to": {"content": S, "immutable": B} | null}
      | {"op": "fill", "request": REQUEST, "response": RESPONSE, "now": N}
      | {"op": "purge"} | {"op": "originDown"} | {"op": "originUp"}
      | {"op": "lookup", "edge": S, "request": REQUEST, "now": N}
      | {"op": "classify", "request": REQUEST, "response": RESPONSE}
RESOURCE: {"authority": S, "path": S, "query": S, "encoding": S}
REQUEST:  {"resource": RESOURCE, "method": "GET" | "HEAD" | other,
           "route": "publicPage" | "publicObject" | "privateObject" | "control"
                    | "ceremony" | "admin",
           "authorization": B, "sessionCookie": B}
RESPONSE: {"content": S, "generation": N,
           "directive": "immutable" | "private" | "no-store" | "none"
                        | {"maxAge": N},
           "setCookie": B, "originIndependent": B}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}
                   | {"hit": {"content": S, "generation": N, "stored": N} | null}
                   | {"store": B, "bypass": S | null}, ...],
         "effective": N, "announced": N, "originUp": B,
         "views": [{"edge": S, "view": N}, ...],
         "entries": [{"resource": RESOURCE, "content": S, "generation": N, "stored": N},
                     ...]}
```

The shared edge cache across generation changes. State-changing steps are
checked by `EdgeCache.check`. `lookup` reports what `EdgeCache.lookup`
returns in the current state and changes nothing; `classify` reports
`EdgeCache.bypass` for a request and response. `cap` defaults to 60.
`query` and `encoding` default to the empty string. Reasons are
`changePending`, `unknownEdge`, `notAnnounced`, `edgeBehind`,
`immutableResource`, `originDown`, `notRendered`, and `bypass:` followed by
`writeMethod`, `privateRoute`, `authorization`, `sessionCookie`,
`setCookie`, or `notPublic`. -/

namespace EdgeCache

open Hub.Runtime.EdgeCache

/-- The name of a bypass reason. -/
def bypassName : Bypass → String
  | .writeMethod => "writeMethod"
  | .privateRoute => "privateRoute"
  | .authorization => "authorization"
  | .sessionCookie => "sessionCookie"
  | .setCookie => "setCookie"
  | .notPublic => "notPublic"

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .changePending => "changePending"
  | .unknownEdge => "unknownEdge"
  | .notAnnounced => "notAnnounced"
  | .edgeBehind => "edgeBehind"
  | .immutableResource => "immutableResource"
  | .originDown => "originDown"
  | .bypass why => s!"bypass:{bypassName why}"
  | .notRendered => "notRendered"

/-- A resource. -/
def parseResource (j : Json) : Except String (Resource String) := do
  return ⟨← field String j "authority", ← field String j "path", fieldOr String j "query" "",
    fieldOr String j "encoding" ""⟩

/-- A resource as JSON. -/
def resourceJson (r : Resource String) : Json :=
  Json.mkObj [("authority", r.authority), ("path", r.path), ("query", r.query),
    ("encoding", r.encoding)]

/-- A route class by name. -/
def parseRoute : String → Except String Route
  | "publicPage" => .ok .publicPage
  | "publicObject" => .ok .publicObject
  | "privateObject" => .ok .privateObject
  | "control" => .ok .control
  | "ceremony" => .ok .ceremony
  | "admin" => .ok .admin
  | other => .error s!"unknown route class: {other}"

/-- A request. -/
def parseRequest (j : Json) : Except String (Request String) := do
  let method : Method :=
    match fieldOr String j "method" "GET" with
    | "GET" => .get
    | "HEAD" => .head
    | _ => .write
  return ⟨← parseResource (sub j "resource"), method,
    ← parseRoute (fieldOr String j "route" "publicPage"), flag j "authorization",
    flag j "sessionCookie"⟩

/-- A cache directive. -/
def parseDirective (j : Json) : Except String Directive :=
  match j.getStr? with
  | .ok "immutable" => .ok .publicImmutable
  | .ok "private" => .ok .private_
  | .ok "no-store" => .ok .noStore
  | .ok "none" => .ok .unmarked
  | .ok other => .error s!"unknown directive: {other}"
  | .error _ => if j.isNull then .ok .unmarked else .ok (.publicFor (nat j "maxAge"))

/-- A response. -/
def parseResponse (j : Json) : Except String (Response String) := do
  return ⟨← field String j "content", nat j "generation", ← parseDirective (sub j "directive"),
    flag j "setCookie", flag j "originIndependent"⟩

/-- One input step: a state-changing event, a lookup, or a classification. -/
inductive Op where
  /-- A step of the protocol. -/
  | event (e : Event String String)
  /-- A lookup at an edge. -/
  | lookup (edge : String) (request : Request String) (now : Nat)
  /-- A classification of a request and response. -/
  | classify (request : Request String) (response : Response String)

/-- One step of the input. -/
def parseStep (j : Json) : Except String Op := do
  let op ← field String j "op"
  match op with
  | "announce" => return .event .announce
  | "adopt" => return .event (.adopt (← field String j "edge"))
  | "change" =>
    let to := sub j "to"
    let published : Option (Published String) ←
      if to.isNull then pure none
      else pure (some ⟨← field String to "content", flag to "immutable"⟩)
    return .event (.change (← parseResource (sub j "resource")) published)
  | "fill" =>
    return .event (.fill (← parseRequest (sub j "request")) (← parseResponse (sub j "response"))
      (nat j "now"))
  | "purge" => return .event .purge
  | "originDown" => return .event .originDown
  | "originUp" => return .event .originUp
  | "lookup" =>
    return .lookup (← field String j "edge") (← parseRequest (sub j "request")) (nat j "now")
  | "classify" =>
    return .classify (← parseRequest (sub j "request")) (← parseResponse (sub j "response"))
  | other => throw s!"unknown edge-cache step: {other}"

/-- Runs the input steps in order, answering each from the model. -/
def walk (tm : Timing) : State String String → List Op → List Json × State String String
  | s, [] => ([], s)
  | s, .event e :: rest =>
    match check s e with
    | .ok () =>
      let later := walk tm (apply s e) rest
      (verdictJson refusalName none :: later.1, later.2)
    | .error why =>
      let later := walk tm s rest
      (verdictJson refusalName (some why) :: later.1, later.2)
  | s, .lookup edge request now :: rest =>
    let later := walk tm s rest
    let hit := optJson (fun (x : Entry String) =>
      Json.mkObj [("content", x.response.content), ("generation", x.response.generation),
        ("stored", x.stored)]) (lookup tm s edge request now)
    (Json.mkObj [("hit", hit)] :: later.1, later.2)
  | s, .classify request response :: rest =>
    let later := walk tm s rest
    let why := bypass request response
    (Json.mkObj [("store", Json.bool (storable request response)),
      ("bypass", optJson (fun (b : Bypass) => (bypassName b : Json)) why)] :: later.1, later.2)

/-- Replays edge cache steps. -/
def run (j : Json) : Except String Json := do
  let tm : Timing := ⟨fieldOr Nat j "cap" Timing.standard.cap⟩
  let edges := strings j "edges"
  let ops ← (items j "steps").mapM parseStep
  let (answers, final) := walk tm (State.initial edges) ops
  return Json.mkObj
    [("steps", Json.arr answers.toArray),
     ("effective", final.effective), ("announced", final.announced),
     ("originUp", Json.bool final.originUp),
     ("views", listJson (fun (e : String) =>
        Json.mkObj [("edge", e), ("view", final.view e)]) edges),
     ("entries", listJson (fun (x : Entry String) =>
        Json.mkObj [("resource", resourceJson x.request.resource),
          ("content", x.response.content), ("generation", x.response.generation),
          ("stored", x.stored)]) final.entries.reverse)]

end EdgeCache

end Reference.Runtime
