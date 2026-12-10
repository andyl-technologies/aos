import Hub.Cache.Replicate
import Reference.Cache.Pipeline

/-!
# Reference command: replication between placements

`cache-replication` replays steps of `Hub.Cache.Replicate` from an empty
cache through the model's own `trace` and prints, for every step, whether
the model accepted it (and the reason if not), then the copies in progress,
the completeness marks, and the pipeline tables a copy touches. A refused
step changes nothing and the replay continues.

```text
input:  the input of the pipeline commands (see `Reference.Cache.Pipeline`), and
        {"rules": {"dropMarks": B, "closureFirst": B}}
STEP:   any pipeline STEP
      | {"op": "copyBegin", "id": N, "key": KEY, "source": PLACEMENT,
         "placement": PLACEMENT, "now": N}
      | {"op": "transfer", "id": N}
      | {"op": "placementComplete" | "placementClear", "placement": PLACEMENT, "hash": N}
output: {"steps": [OUTCOME, ...],
         "epoch": N,
         "copies": [{"ticket": N, "source": PLACEMENT, "expect": IDENTITY}, ...],
         "complete": [{"placement": PLACEMENT, "hash": N}, ...],
         "cache_write_tickets": [TICKET, ...],
         "reserved": N, "used": N, "quota_ledger": [...],
         "store": [...], "object_placements": [...], "cache_objects": [...],
         "object_deletion_jobs": [...], "object_deletion_leaks": [...]}
```

In `copyBegin`, `placement` is the destination, as it is the placement of
the ticket the step begins. `rules` switches the layer's two rules off; both
default to true, which is the specification. The pipeline always runs under
its own specification.

Reasons are the pipeline's reasons, and for the layer's own refusals:
`copyTicket`, `samePlacement`, `sourceMissing`, `sourceDirty`, `noSuchCopy`,
`ticketNotActive`, `sourceChanged`, `notActive`, `notPresent`, and
`narinfoDirty`.
-/

open Lean

namespace Reference.Cache

open Hub.Cache
open Reference.Coordination (outcomeJson)

namespace Replication

open Hub.Cache.Replicate (Copy Rules)

section

variable [Names]

/-- The name of a refusal. -/
def refusalName : Hub.Cache.Replicate.Refusal → String
  | .cache why => Reference.Cache.refusalName why
  | .copyTicket => "copyTicket"
  | .samePlacement => "samePlacement"
  | .sourceMissing => "sourceMissing"
  | .sourceDirty => "sourceDirty"
  | .noSuchCopy => "noSuchCopy"
  | .ticketNotActive => "ticketNotActive"
  | .sourceChanged => "sourceChanged"
  | .notActive => "notActive"
  | .notPresent => "notPresent"
  | .narinfoDirty => "narinfoDirty"

/-- The rules an input leaves in force; each defaults to on. -/
def parseRules (j : Json) : Rules :=
  let given := fieldOr Json j "rules" Json.null
  { dropMarks := fieldOr Bool given "dropMarks" true
    closureFirst := fieldOr Bool given "closureFirst" true }

/-- The source placement of a copy. -/
def parseSource (j : Json) : Except String Placement := do
  parsePlacement (Json.mkObj [("placement", ← field Json j "source")])

/-- One step: a step of the layer, or any pipeline step. -/
def parseStep (j : Json) : Except String Hub.Cache.Replicate.Event := do
  match (← field String j "op") with
  | "copyBegin" =>
    return .copyBegin (nat j "id") (← parseKey (← field Json j "key")) (← parseSource j)
      (← parsePlacement j) (nat j "now")
  | "transfer" => return .transfer (nat j "id")
  | "placementComplete" => return .placementComplete (← parsePlacement j) (nat j "hash")
  | "placementClear" => return .placementClear (← parsePlacement j) (nat j "hash")
  | _ => return .cache (← Reference.Cache.parseStep j)

/-- A copy row as JSON. -/
def copyJson (c : Copy) : Json :=
  Json.mkObj [("ticket", c.ticket), ("source", placementName c.source),
    ("expect", identityJson c.expect)]

/-- A completeness mark as JSON. -/
def markJson (m : Placement × Hash) : Json :=
  Json.mkObj [("placement", placementName m.1), ("hash", m.2)]

/-- Replays the input's steps from an empty cache through the model's trace
and prints the outcomes, the copies, the marks, and the pipeline tables. -/
def replay (j : Json) : Except String Json := do
  let world := parseWorld j
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) :=
    Hub.Cache.Replicate.trace (parseRules j) world (parseTiming j) .initial events
  let view : View := { world := world, hashes := nats j "hashes", state := final.cache }
  let sections : List Section :=
    [ticketsSection, quotaSection, storeSection, presenceSection, objectsSection, jobsSection,
     leaksSection]
  return Json.mkObj
    ([("steps", listJson (outcomeJson refusalName) outcomes), ("epoch", final.cache.epoch),
      ("copies", listJson copyJson final.copies), ("complete", listJson markJson final.complete)] ++
      sections.flatMap fun part => part view)

end

/-- Replays replication steps in the deployment the input names. -/
def run (j : Json) : Except String Json :=
  let names : Names := ⟨parseNames j⟩
  @replay names j

/-- The command table, under the name the vector runner looks for. -/
def commands : List Reference.Command := [("cache-replication", run)]

end Replication

/-- The commands this module adds to `hub-model`. -/
def replicationCommands : List Reference.Command := Replication.commands

end Reference.Cache
