import Hub.Control.RevisionInvariant
import Reference.Control.Common

/-!
# Reference command `revision`: revisions

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "define",  "resource": S, "needsPin": B}
      | {"op": "stage",   "resource": S, "content": S}
      | {"op": "fail",    "resource": S, "revision": N}
      | {"op": "publish", "resource": S, "revision": N, "expected": N}
      | {"op": "observe", "resource": S, "revision": N, "ready": B}
      | {"op": "enable",  "resource": S, "pin": {"target": S, "revision": N} ?}
      | {"op": "disable", "resource": S}
      | {"op": "attach",  "holder": S, "target": S, "revision": N}
      | {"op": "detach",  "holder": S, "target": S, "revision": N}
      | {"op": "revoke",  "resource": S, "revision": N}
      | {"op": "prune",   "resource": S, "revision": N}
      | {"op": "reserveUrl", "url": S, "resource": S}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "resources": [{"resource": S, "head_revision": N | null, "resource_version": N,
                        "next_revision": N,
                        "observed": {"revision": N, "ready": B} | null,
                        "enabled": B, "needs_pin": B, "effective": B,
                        "revisions": [{"revision": N,
                                       "state": "building" | "published" | "failed" | "revoked",
                                       "content": S | null}, ...]} | {"resource": S,
                                       "defined": false}, ...],
         "dependents": [{"holder": S, "target": S, "revision": N, "route_pin": B}, ...],
         "route_url_reservations": [{"url": S, "resource": S}, ...]}
```

`resources` lists every resource a step names, with the revisions that still
exist. `dependents` is oldest first. `route_url_reservations` lists the URLs
the steps name that are reserved. Reasons are `resourceExists`,
`noSuchResource`, `noSuchRevision`, `notBuilding`, `staleHead`,
`supersededBuild`, `notHead`, `alreadyEnabled`, `notReady`, `pinRequired`,
`notEnabled`, `notPublished`, `noSuchDependent`, `isHead`, `stillReferenced`,
`stillBuilding`, `urlReserved`. -/

open Lean

namespace Reference.Control

open Reference.Coordination (outcomeJson stringsJson strings)

namespace Revision

open Hub.Control.Revision

/-- The name of a refusal. -/
def refusalName : Refusal → String
  | .resourceExists => "resourceExists"
  | .noSuchResource => "noSuchResource"
  | .noSuchRevision => "noSuchRevision"
  | .notBuilding => "notBuilding"
  | .staleHead => "staleHead"
  | .supersededBuild => "supersededBuild"
  | .notHead => "notHead"
  | .alreadyEnabled => "alreadyEnabled"
  | .notReady => "notReady"
  | .pinRequired => "pinRequired"
  | .notEnabled => "notEnabled"
  | .notPublished => "notPublished"
  | .noSuchDependent => "noSuchDependent"
  | .isHead => "isHead"
  | .stillReferenced => "stillReferenced"
  | .stillBuilding => "stillBuilding"
  | .urlReserved => "urlReserved"

/-- The name of a revision state. -/
def stateName : RevState → String
  | .building => "building"
  | .published => "published"
  | .failed => "failed"
  | .revoked => "revoked"

/-- One step of the input. -/
def parseStep (j : Json) : Except String (Event String String String) := do
  let op ← field String j "op"
  let revision := nat j "revision"
  match op with
  | "define" => return .define (← field String j "resource") (flag j "needsPin")
  | "stage" => return .stage (← field String j "resource") (fieldOr String j "content" "")
  | "fail" => return .fail (← field String j "resource") revision
  | "publish" => return .publish (← field String j "resource") revision (nat j "expected")
  | "observe" => return .observe (← field String j "resource") revision (flag j "ready")
  | "enable" =>
    let pin := (fieldOpt Json j "pin").bind fun p =>
      (fieldOpt String p "target").map fun target => (target, nat p "revision")
    return .enable (← field String j "resource") pin
  | "disable" => return .disable (← field String j "resource")
  | "attach" => return .attach (← field String j "holder") (← field String j "target") revision
  | "detach" => return .detach (← field String j "holder") (← field String j "target") revision
  | "revoke" => return .revoke (← field String j "resource") revision
  | "prune" => return .prune (← field String j "resource") revision
  | "reserveUrl" => return .reserveUrl (← field String j "url") (← field String j "resource")
  | other => throw s!"unknown revision step: {other}"

/-- The resources a step names. -/
def resourcesOf : Event String String String → List String
  | .define r _ => [r]
  | .stage r _ => [r]
  | .fail r _ => [r]
  | .publish r _ _ => [r]
  | .observe r _ _ => [r]
  | .enable r pin => r :: (pin.map (·.1)).toList
  | .disable r => [r]
  | .attach _ target _ => [target]
  | .detach _ target _ => [target]
  | .revoke r _ => [r]
  | .prune r _ => [r]
  | .reserveUrl _ r => [r]

/-- A resource as JSON. -/
def resourceJson (s : State String String String) (resource : String) : Json :=
  match s.heads resource with
  | none => Json.mkObj [("resource", resource), ("defined", Json.bool false)]
  | some h =>
    let revisions := (List.range h.next).filterMap fun n =>
      (s.revs (resource, n)).map fun state =>
        Json.mkObj
          [("revision", n), ("state", stateName state),
           ("content", optJson Json.str (s.contents (resource, n)))]
    let observed := optJson
      (fun (o : Observation) =>
        Json.mkObj [("revision", o.revision), ("ready", Json.bool o.ready)])
      h.observed
    Json.mkObj
      [("resource", resource), ("head_revision", optJson (fun (n : Nat) => n) h.revision),
       ("resource_version", h.version), ("next_revision", h.next), ("observed", observed),
       ("enabled", Json.bool h.enabled), ("needs_pin", Json.bool h.needsPin),
       ("effective", Json.bool (s.effective resource)), ("revisions", Json.arr revisions.toArray)]

/-- Replays revision steps from nothing. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace State.initial events
  let resources := (events.flatMap resourcesOf).eraseDups
  let urls := (events.filterMap fun
    | .reserveUrl url _ => some url
    | _ => none).eraseDups
  let dependents := final.deps.reverse.map fun d =>
    Json.mkObj
      [("holder", d.holder), ("target", d.target), ("revision", d.revision),
       ("route_pin", Json.bool d.route)]
  let reservations := urls.filterMap fun url =>
    (final.urls url).map fun resource => Json.mkObj [("url", url), ("resource", resource)]
  return Json.mkObj
    [("steps", listJson (outcomeJson refusalName) outcomes),
     ("resources", listJson (resourceJson final) resources),
     ("dependents", Json.arr dependents.toArray),
     ("route_url_reservations", Json.arr reservations.toArray)]

/-- The command this module adds to `hub-model`. -/
def commands : List Reference.Command := [("revision", run)]

end Revision

end Reference.Control
