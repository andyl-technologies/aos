import Hub.Runtime.EdgePurge
import Reference.Runtime.EdgeCache
import Reference.Json
import Reference.Run

/-!
# Reference commands: targeted purge of the edge cache

The `edge-purge` command of the runtime area. The command table is in
`Reference.Runtime`.
-/

open Lean

namespace Reference.Runtime

open Reference.Coordination (strings)

/-! ## `edge-purge`

```text
input:  {"edges": [S, ...], "cap": N, "steps": [STEP, ...]}
STEP:   any step of `edge-cache`
      | {"op": "update", "resource": RESOURCE, "content": S}
      | {"op": "lateFill", "request": REQUEST, "response": RESPONSE, "now": N}
      | {"op": "deliver", "resource": RESOURCE}
      | {"op": "lose", "resource": RESOURCE}
      | {"op": "hideByPurge", "resource": RESOURCE}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}
                   | {"hit": {"content": S, "generation": N, "stored": N} | null}
                   | {"store": B, "bypass": S | null}, ...],
         "effective": N,
         "purges": [RESOURCE, ...],
         "entries": [{"resource": RESOURCE, "content": S, "generation": N, "stored": N},
                     ...]}
```

The edge cache with content updates and targeted purges, checked by
`EdgePurge.check`. RESOURCE, REQUEST, and RESPONSE are as for `edge-cache`,
and `change`, `fill`, `lookup`, and `classify` mean what they mean there.
`update` commits new public content with no new generation and sends a
purge; `deliver` and `lose` end a purge in transit; `lateFill` stores a
response rendered earlier. `hideByPurge` is not a step of the protocol: it
applies `EdgePurge.hideByPurge`, the weaker design that makes a resource
private under the same generation and relies on the purge, and is always
reported accepted. `purges` are the purges still in transit, oldest first.
Reasons are `notMutablePublic`, `bypass`, `notRendered`, `noSuchPurge`, and
`cache:` followed by a reason of `edge-cache`. -/

namespace EdgePurge

open Hub.Runtime.EdgePurge
open Hub.Runtime.EdgeCache (Resource Request Response Entry Timing lookup bypass storable Bypass)
open EdgeCache (parseResource parseRequest parseResponse resourceJson bypassName)

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .cache why => s!"cache:{EdgeCache.refusalName why}"
  | .notMutablePublic => "notMutablePublic"
  | .bypass => "bypass"
  | .notRendered => "notRendered"
  | .noSuchPurge => "noSuchPurge"

/-- One input step. -/
inductive Op where
  /-- A step of the protocol. -/
  | event (e : Event String String)
  /-- A lookup at an edge. -/
  | lookup (edge : String) (request : Request String) (now : Nat)
  /-- A classification of a request and response. -/
  | classify (request : Request String) (response : Response String)
  /-- The weaker design: hide a resource by purge alone. -/
  | hideByPurge (resource : Resource String)

/-- One step of the input. -/
def parseStep (j : Json) : Except String Op := do
  let op ← field String j "op"
  match op with
  | "update" =>
    return .event (.update (← parseResource (sub j "resource")) (← field String j "content"))
  | "lateFill" =>
    return .event (.lateFill (← parseRequest (sub j "request"))
      (← parseResponse (sub j "response")) (nat j "now"))
  | "deliver" => return .event (.deliver (← parseResource (sub j "resource")))
  | "lose" => return .event (.lose (← parseResource (sub j "resource")))
  | "hideByPurge" => return .hideByPurge (← parseResource (sub j "resource"))
  | _ =>
    match ← EdgeCache.parseStep j with
    | .event e => return .event (.cache e)
    | .lookup edge request now => return .lookup edge request now
    | .classify request response => return .classify request response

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
        ("stored", x.stored)]) (lookup tm s.cache edge request now)
    (Json.mkObj [("hit", hit)] :: later.1, later.2)
  | s, .classify request response :: rest =>
    let later := walk tm s rest
    (Json.mkObj [("store", Json.bool (storable request response)),
      ("bypass", optJson (fun (b : Bypass) => (bypassName b : Json)) (bypass request response))]
      :: later.1, later.2)
  | s, .hideByPurge resource :: rest =>
    let later := walk tm (hideByPurge s resource) rest
    (verdictJson refusalName none :: later.1, later.2)

/-- Replays edge cache steps with updates and purges. -/
def run (j : Json) : Except String Json := do
  let tm : Timing := ⟨fieldOr Nat j "cap" Timing.standard.cap⟩
  let ops ← (items j "steps").mapM parseStep
  let (answers, final) := walk tm (State.initial (strings j "edges")) ops
  return Json.mkObj
    [("steps", Json.arr answers.toArray),
     ("effective", final.cache.effective),
     ("purges", listJson resourceJson final.purges.reverse),
     ("entries", listJson (fun (x : Entry String) =>
        Json.mkObj [("resource", resourceJson x.request.resource),
          ("content", x.response.content), ("generation", x.response.generation),
          ("stored", x.stored)]) final.cache.entries.reverse)]

end EdgePurge

end Reference.Runtime
